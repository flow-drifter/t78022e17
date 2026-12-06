//! `http` (providers.md §3): one list at one HTTPS URL. A provider is one URL: its one file,
//! [`FILE`] (`response`), is what the URL answers, read by its one feed.
//!
//! - **Config:** `{url, headers?, date_line_regex?}`. `url`: `https://`, a host, no user info, no
//!   fragment; a query is part of it ([`check_feed_url`]). A header other than the plain ones
//!   (`Accept`, `User-Agent`, …) carries a credential, written as `${secret:name}` (README §2
//!   Secrets); headers go to the URL's host only, never across a redirect.
//! - **File:** one, [`FILE`], which `files` selects by default; its feed's id is the provider's id
//!   and its default name the provider's name (feeds.md §1). **Location:** the URL (editing it
//!   points the feed elsewhere). **Lists files:** no.
//! - **Probe on the first check:** a plain GET (body, `ETag`, `Last-Modified`, size, any date
//!   line), the same GET conditionally (`304` support?), and `Range: bytes=0-4095` (`206`
//!   support?). The method found goes in the file's `state.method`.
//! - **Check ladder:** (1) `conditional`: `If-None-Match` / `If-Modified-Since`; (2) `range`: the
//!   first 4 KiB, comparing the total size from `Content-Range`, the date line and the hash of
//!   those bytes, then a full GET if any differ, and at least one full GET a day; (3) `full`: a
//!   full GET compared by SHA-256. A body identical to the last run's is `Unchanged` (with the
//!   new validators in `state`); a `404` or `410` is `Missing`.
//! - **Change time:** `Last-Modified`, else a header date line, else an interval.
//!   `version` = the ETag, else the SHA-256; `updated_at` = that time, or the download time.
//! - **Server cooldowns:** a `429` or `503` with a valid `Retry-After` (delta-seconds or an HTTP
//!   date, [`cooldown_of`]) is `RateLimited` until then, however long past an hour (held to
//!   [`super::dates::MAX_COOLDOWN`]). Every request of a check, the probes and the `range` rung's
//!   full GET included, goes through [`Module::send`]: none goes out while the provider's pause
//!   scope cools down, and the first cooldown met stops the check's requests. The scope is the
//!   URL's origin ([`pause_scope_of`]), so lists on other hosts carry on. Without a valid
//!   `Retry-After` (or with a date already past) the status is an ordinary failure, under the
//!   error backoff and `min_interval`. A probe that meets a cooldown after its download keeps
//!   the download and leaves `method` unset, so the next check probes again.
//!
//! A `Range` answer never confirms a held run (feeds.md §5): its method is `range`.

pub mod archive;
mod members;

use archive::Format;
use std::collections::BTreeMap;

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest;
use url::Url;

use super::client::{HttpError, Req, Resp};
use super::{
    ChangeTime, CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, LastRun, Normalized, ProviderCheck,
    StagedFile,
};

/// How much of a list's head the `range` rung reads.
pub const HEAD_BYTES: u64 = 4096;
/// The full-download backstop on the `range` rung (feed-scheduling.md §5).
pub const FULL_EVERY: jiff::SignedDuration = jiff::SignedDuration::from_hours(24);
/// The most extra headers a provider may send.
const MAX_HEADERS: usize = 32;
/// The longest `date_line_regex`.
const MAX_REGEX: usize = 512;
/// What a response head costs, for the scheduler's cost ratio.
pub const HEAD_COST: u64 = 600;
/// A provider's one file: what its URL answers (no file name is empty).
pub const FILE: &str = "response";

/// An `http` feed provider's settings.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The list's `https://` URL (a query is part of it; no user info or fragment).
    pub url: String,
    /// Decode archive bytes after HTTP content decoding. ZIP is reserved and currently refused.
    #[serde(default)]
    pub archive: Format,
    /// Limits for reading an archive.
    #[serde(default)]
    pub archive_limits: archive::Limits,
    /// Extra request headers. Any header but `Accept`, `Accept-Language`, `Cache-Control`,
    /// `Content-Type`, `Pragma` and `User-Agent` takes only `${secret:name}` references; headers
    /// go to the URL's host only, never across a redirect.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// A regular expression for the list's date line; its first capture group (or the whole
    /// match) is the time of the last change. Without it, a comment line such as
    /// `! Last modified: …` or `# Updated : …` is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date_line_regex: Option<String>,
}

/// What a file keeps between checks.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// `conditional`, `range` or `full`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// SHA-256 of the whole body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// SHA-256 of the first [`HEAD_BYTES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha256: Option<String>,
    /// Times in chrono's default serde form, as stored states have always held them (README §2).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "picket_api::time::autosi_opt"
    )]
    pub date_line: Option<Timestamp>,
    /// The last full GET.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "picket_api::time::autosi_opt"
    )]
    pub last_full: Option<Timestamp>,
}

#[derive(Default)]
pub struct Module;

/// The longest URL: a 2,048-byte base and a 2,048-byte path under it, up to three times that
/// once percent-encoded.
pub const MAX_URL: usize = 2048 + 3 * 2048;

/// Checks an `https://` URL with a host and no user info: a user name or password in a URL
/// would go out as Basic auth on every hop of a same-host redirect (README §2 Secrets:
/// credentials go only to the host they're configured for); credentials go in headers.
pub fn check_url(url: &str) -> Result<Url, String> {
    if url.len() > MAX_URL {
        return Err(format!("the url is longer than {MAX_URL} bytes"));
    }
    let u = Url::parse(url).map_err(|_| "the url isn't a URL".to_string())?;
    if u.scheme() != "https" {
        return Err("the url must be https:// (downloads are HTTPS only)".into());
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err("the url has no host".into());
    }
    if has_user_info(&u) {
        return Err("the url can't hold a user name or password; use a header with a secret".into());
    }
    Ok(u)
}

/// True when `u` carries a user name or a password.
pub fn has_user_info(u: &Url) -> bool {
    !u.username().is_empty() || u.password().is_some()
}

/// Checks a provider's `url` ([`check_url`]; no fragment, which a server never sees).
pub fn check_feed_url(url: &str) -> Result<Url, String> {
    let u = check_url(url)?;
    if u.fragment().is_some() {
        return Err("the url can't have a #fragment".into());
    }
    Ok(u)
}

/// A URL as providers are matched by it (adding a feed by URL): parsed, so the scheme and host
/// are lowercase and a default port is dropped, without a fragment; otherwise exact, the query
/// included.
pub fn url_key(u: &Url) -> String {
    let mut u = u.clone();
    u.set_fragment(None);
    u.to_string()
}

/// The refusal of any file but [`FILE`].
fn one_file() -> String {
    format!("an http provider has one file, {FILE:?}: its url's answer")
}

/// Builds a GET with the feed's headers (credentials marked).
pub fn base_get(url: &Url, headers: &BTreeMap<String, String>) -> Result<Req, HttpError> {
    let mut r = Req::get(url.clone());
    for (k, v) in headers {
        let plain = crate::LITERAL_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(k));
        r = if plain {
            r.header(k, v)?
        } else {
            r.credential(k, v)?
        };
    }
    Ok(r)
}

/// `Content-Range: bytes 0-4095/123456` → the total size (`None` for `*` or junk).
pub fn content_range_total(v: &str) -> Option<u64> {
    let v = v.trim();
    let rest = v.strip_prefix("bytes")?.trim_start();
    let (_, total) = rest.split_once('/')?;
    let total = total.trim();
    if total.len() > 20 {
        return None;
    }
    total.parse().ok()
}

/// An ETag as a version: trimmed, at most 256 bytes of visible ASCII.
pub fn etag_of(resp: &Resp) -> Option<String> {
    let v = resp.header("etag")?.trim();
    (!v.is_empty() && v.len() <= 256 && v.bytes().all(|b| (0x21..0x7f).contains(&b))).then(|| v.to_string())
}

/// `Last-Modified` as received (for `If-Modified-Since`) and as a time.
pub fn last_modified_of(resp: &Resp) -> Option<(String, Timestamp)> {
    let v = resp.header("last-modified")?.trim();
    if v.len() > 80 {
        return None;
    }
    super::dates::parse_http_date(v).map(|t| (v.to_string(), t))
}

/// The first `n` bytes of a staged file.
pub async fn read_head(f: &StagedFile, n: u64) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut out = Vec::new();
    if let Ok(file) = tokio::fs::File::open(f.path()).await {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort bounded read; empty/partial result is handled"
        )]
        let _ = file.take(n).read_to_end(&mut out).await;
    }
    out
}

/// A server cooldown (providers.md §2): on a `429` (RFC 6585 §4) or `503` (RFC 9110 §15.6.4),
/// the deadline its `Retry-After` names ([`super::dates::retry_after`]), bounded
/// ([`super::dates::bound_cooldown`]). `None` for any other status, or without a valid
/// `Retry-After` after `now`: the answer is then an ordinary failure.
pub fn cooldown_of(resp: &Resp, now: Timestamp) -> Option<Timestamp> {
    cooldown_from(resp.status.as_u16(), resp.header("retry-after"), now)
}

/// [`cooldown_of`] from an answer's status and `Retry-After`.
pub fn cooldown_from(status: u16, retry_after: Option<&str>, now: Timestamp) -> Option<Timestamp> {
    if !matches!(status, 429 | 503) {
        return None;
    }
    let until = super::dates::retry_after(retry_after?, now)?;
    super::dates::bound_cooldown(until, now)
}

/// The pause scope of a provider at `url` (providers.md §2): `http:` and the URL's origin
/// (scheme, host, a port other than the default), so providers on one server share a cooldown
/// and those on others don't. `http` alone for a URL that doesn't parse.
pub fn pause_scope_of(url: &str) -> String {
    Url::parse(url).map_or_else(
        |_| "http".to_string(),
        |u| format!("http:{}", u.origin().ascii_serialization()),
    )
}

/// A failed check for an unexpected status (providers.md §2: anything but 200, 206 or 304).
pub fn bad_status(resp: &Resp) -> CheckError {
    CheckError::Failed(anyhow::anyhow!(
        "the server answered HTTP {}",
        resp.status.as_u16()
    ))
}

fn compile_regex(re: Option<&str>) -> Result<Option<regex::Regex>, String> {
    match re {
        None => Ok(None),
        Some(r) if r.len() > MAX_REGEX => Err(format!("date_line_regex is longer than {MAX_REGEX} bytes")),
        Some(r) => regex::RegexBuilder::new(r)
            .size_limit(256 * 1024)
            .dfa_size_limit(256 * 1024)
            .build()
            .map(Some)
            .map_err(|_| "date_line_regex isn't a valid regular expression".to_string()),
    }
}

/// One full download's facts.
enum Transfer {
    File(CheckOutcome),
    Archive(Full),
}

struct Full {
    target_hash: String,
    kind: Format,
    file: StagedFile,
    etag: Option<String>,
    last_modified: Option<(String, Timestamp)>,
    date_line: Option<Timestamp>,
    head_sha256: String,
}

// Redirect targets can carry signed queries. Keep only a digest in provider state.
fn target_hash(resp: &Resp) -> String {
    blake3::hash(url_key(&resp.url).as_bytes()).to_hex().to_string()
}

async fn full_from(
    ctx: &Ctx,
    cfg: &Config,
    resp: Resp,
    re: Option<&regex::Regex>,
) -> Result<Full, CheckError> {
    if resp.is_html() {
        return Err(CheckError::from(HttpError::Refused(
            "the server answered with text/html (a captive portal or an error page)".into(),
        )));
    }
    let target_hash = target_hash(&resp);
    let etag = etag_of(&resp);
    let last_modified = last_modified_of(&resp);
    let mut writer = ctx.stage_file().await?;
    let head_bytes = usize::try_from(HEAD_BYTES).map_err(anyhow::Error::from)?;
    let mut head = Vec::with_capacity(head_bytes);
    resp.stream_checked(&mut writer, &ctx.cancel, |chunk, total| {
        head.extend_from_slice(&chunk[..chunk.len().min(head_bytes - head.len())]);
        let archive = match cfg.archive {
            Format::Auto => archive::detect(&head) != Format::None,
            Format::None => false,
            _ => true,
        };
        if archive && total > cfg.archive_limits.compressed_bytes {
            return Err(HttpError::Refused(
                archive::compressed_too_large(cfg.archive_limits.compressed_bytes).to_string(),
            ));
        }
        Ok(())
    })
    .await?;
    let file = writer.finish().await?;
    let kind = match cfg.archive {
        Format::Auto => archive::detect(&head),
        other => other,
    };
    Ok(Full {
        target_hash,
        kind,
        date_line: super::dates::find_date_line(&head, re),
        head_sha256: hex::encode(sha2::Sha256::digest(&head)),
        etag,
        last_modified,
        file,
    })
}

/// A failed check for a status that means the file is gone (`404`, `410`): `Missing`.
fn missing_or_bad(resp: &Resp) -> CheckError {
    match resp.status.as_u16() {
        404 | 410 => CheckError::Missing,
        _ => bad_status(resp),
    }
}

impl Module {
    /// Sends one request of a check behind the server's cooldown (providers.md §2): none goes
    /// out while the provider's pause scope cools down ([`Ctx::cooldown`]); an answer that asks
    /// for a cooldown ([`cooldown_of`]) is `RateLimited`, noted in `ctx` so no later request of
    /// the check goes out either.
    async fn send(&self, ctx: &Ctx, req: Req) -> Result<Resp, CheckError> {
        if let Some(until) = ctx.cooldown() {
            return Err(CheckError::RateLimited { until });
        }
        let resp = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(HttpError::Cancelled.into()),
            response = ctx.http.send(req) => response?,
        };
        // The answer's own time: a `Retry-After` in seconds counts from it, not from the check's
        // start.
        let now = Timestamp::now().max(ctx.now);
        if let Some(until) = cooldown_of(&resp, now) {
            resp.discard();
            ctx.note_cooldown(until);
            return Err(CheckError::RateLimited { until });
        }
        Ok(resp)
    }

    /// The outcome of a full download, given the previous state.
    fn outcome(
        &self,
        ctx: &Ctx,
        full: Full,
        method_state: Option<String>,
        prev: &State,
        method: &'static str,
    ) -> CheckOutcome {
        let state = State {
            method: method_state,
            etag: full.etag.clone(),
            last_modified: full.last_modified.as_ref().map(|(s, _)| s.clone()),
            sha256: Some(full.file.sha256().to_string()),
            size: Some(full.file.size()),
            head_sha256: Some(full.head_sha256.clone()),
            date_line: full.date_line,
            last_full: Some(ctx.now),
        };
        let bytes = full.file.size() + HEAD_COST;
        let state_json = serde_json::to_value(&state).unwrap_or(Value::Null);
        if prev.sha256.as_deref() == Some(full.file.sha256()) {
            return CheckOutcome::Unchanged {
                state: Some(state_json),
                observed: vec![],
                file: Some(full.file),
                bytes,
                method,
            };
        }
        let exact = full.last_modified.as_ref().map(|(_, t)| *t).or(full.date_line);
        let change_times = match (exact, ctx.last_ok) {
            (Some(t), _) => vec![ChangeTime::Exact(t)],
            (None, Some(lo)) => vec![ChangeTime::Interval { lo, hi: ctx.now }],
            (None, None) => vec![],
        };
        CheckOutcome::Changed {
            updated_at: exact.unwrap_or(ctx.now),
            version: full
                .etag
                .clone()
                .unwrap_or_else(|| full.file.sha256().to_string()),
            state: state_json,
            change_times,
            file: full.file,
            bytes,
            method,
        }
    }

    /// First check: plain GET, then the conditional and Range probes (providers.md §3). A probe
    /// that meets a server cooldown stops probing: the download stands, `method` stays unset
    /// and the next check probes again; the cooldown is noted in `ctx` ([`Module::send`]).
    /// `prev`: the file's state when an earlier probe was cut short (empty on its first check).
    async fn probe(
        &self,
        ctx: &Ctx,
        cfg: &Config,
        url: &Url,
        re: Option<&regex::Regex>,
        prev: &State,
    ) -> Result<Transfer, CheckError> {
        let resp = self.send(ctx, base_get(url, &cfg.headers)?).await?;
        if resp.status != http::StatusCode::OK {
            return Err(missing_or_bad(&resp));
        }
        let full = full_from(ctx, cfg, resp, re).await?;
        if full.kind != Format::None {
            return Ok(Transfer::Archive(full));
        }
        // The same GET, conditionally.
        let mut conditional = false;
        let mut cut_short = false;
        if full.etag.is_some() || full.last_modified.is_some() {
            let mut r = base_get(url, &cfg.headers)?;
            if let Some(e) = &full.etag {
                r = r.header("if-none-match", e)?;
            }
            if let Some((lm, _)) = &full.last_modified {
                r = r.header("if-modified-since", lm)?;
            }
            match self.send(ctx, r).await {
                Ok(resp) => {
                    conditional = resp.status == http::StatusCode::NOT_MODIFIED;
                    resp.discard();
                }
                Err(CheckError::RateLimited { .. }) => cut_short = true,
                Err(_) if ctx.cancel.is_cancelled() => cut_short = true,
                Err(_) => {}
            }
        }
        let mut method = if conditional { "conditional" } else { "full" };
        if !conditional && !cut_short {
            let r = base_get(url, &cfg.headers)?
                .header("range", &format!("bytes=0-{}", HEAD_BYTES - 1))?
                .header("accept-encoding", "identity")?;
            match self.send(ctx, r).await {
                Ok(resp)
                    if resp.status == http::StatusCode::PARTIAL_CONTENT
                        && resp
                            .header("content-range")
                            .and_then(content_range_total)
                            .is_some_and(|t| t == full.file.size()) =>
                {
                    method = "range";
                }
                Err(CheckError::RateLimited { .. }) => cut_short = true,
                Err(_) if ctx.cancel.is_cancelled() => cut_short = true,
                _ => {}
            }
        }
        let method = (!cut_short).then(|| method.to_string());
        Ok(Transfer::File(self.outcome(ctx, full, method, prev, "probe")))
    }

    async fn full_check(
        &self,
        cfg: &Config,
        ctx: &Ctx,
        st: &State,
        re: Option<&regex::Regex>,
        req: Req,
        method: &'static str,
    ) -> Result<Transfer, CheckError> {
        let resp = self.send(ctx, req).await?;
        match resp.status {
            http::StatusCode::NOT_MODIFIED if method == "conditional" => {
                Ok(Transfer::File(CheckOutcome::Unchanged {
                    state: None,
                    observed: vec![],
                    file: None,
                    bytes: HEAD_COST,
                    method,
                }))
            }
            http::StatusCode::OK => {
                // The whole file came back (also to a conditional GET): a full download.
                let full = full_from(ctx, cfg, resp, re).await?;
                if full.kind != Format::None {
                    return Ok(Transfer::Archive(full));
                }
                Ok(Transfer::File(self.outcome(
                    ctx,
                    full,
                    st.method.clone(),
                    st,
                    "full",
                )))
            }
            _ => Err(missing_or_bad(&resp)),
        }
    }

    /// One file's check (the probe on its first, then its rung of the ladder).
    async fn check_one(
        &self,
        ctx: &Ctx,
        cfg: &Config,
        url: &Url,
        re: Option<&regex::Regex>,
        last: Option<&LastRun>,
    ) -> Result<Transfer, CheckError> {
        let st: State = last
            .and_then(|l| serde_json::from_value(l.state.clone()).ok())
            .unwrap_or_default();
        let Some(method) = st.method.clone().filter(|_| last.is_some()) else {
            // The first check, or one after a probe a cooldown cut short (its state kept, so an
            // unchanged body is `Unchanged`).
            let prev = if last.is_some() { st } else { State::default() };
            return self.probe(ctx, cfg, url, re, &prev).await;
        };
        match method.as_str() {
            "conditional" => {
                let mut r = base_get(url, &cfg.headers)?;
                if let Some(e) = &st.etag {
                    r = r.header("if-none-match", e)?;
                }
                if let Some(lm) = &st.last_modified {
                    r = r.header("if-modified-since", lm)?;
                }
                self.full_check(cfg, ctx, &st, re, r, "conditional").await
            }
            "range" => {
                let full_due = st.last_full.is_none_or(|t| ctx.now - t >= FULL_EVERY);
                if !full_due {
                    let r = base_get(url, &cfg.headers)?
                        .header("range", &format!("bytes=0-{}", HEAD_BYTES - 1))?
                        .header("accept-encoding", "identity")?;
                    let resp = self.send(ctx, r).await?;
                    match resp.status {
                        http::StatusCode::PARTIAL_CONTENT => {
                            if resp.is_html() {
                                return Err(CheckError::Failed(anyhow::anyhow!(
                                    "the server answered with text/html (a captive portal or an error page)"
                                )));
                            }
                            let total = resp.header("content-range").and_then(content_range_total);
                            let head = resp
                                .bytes_limited(usize::try_from(HEAD_BYTES).unwrap_or(usize::MAX))
                                .await?;
                            let same = total.is_some()
                                && total == st.size
                                && st.head_sha256.as_deref()
                                    == Some(hex::encode(sha2::Sha256::digest(&head)).as_str())
                                && super::dates::find_date_line(&head, re) == st.date_line;
                            if same {
                                return Ok(Transfer::File(CheckOutcome::Unchanged {
                                    state: None,
                                    observed: vec![],
                                    file: None,
                                    bytes: head.len() as u64 + HEAD_COST,
                                    method: "range",
                                }));
                            }
                        }
                        http::StatusCode::OK => {
                            // The server ignored the Range header: this is a full answer.
                            let full = full_from(ctx, cfg, resp, re).await?;
                            if full.kind != Format::None {
                                return Ok(Transfer::Archive(full));
                            }
                            return Ok(Transfer::File(self.outcome(
                                ctx,
                                full,
                                Some("full".into()),
                                &st,
                                "full",
                            )));
                        }
                        _ => return Err(missing_or_bad(&resp)),
                    }
                }
                let r = base_get(url, &cfg.headers)?;
                self.full_check(cfg, ctx, &st, re, r, "full").await
            }
            _ => {
                let r = base_get(url, &cfg.headers)?;
                self.full_check(cfg, ctx, &st, re, r, "full").await
            }
        }
    }
}

#[async_trait::async_trait]
impl DownloadModule for Module {
    fn id(&self) -> &'static str {
        "http"
    }

    fn config_schema(&self) -> schemars::Schema {
        super::schema_of::<Config>()
    }

    fn location(&self, cfg: &Value) -> String {
        cfg.get("url")
            .and_then(Value::as_str)
            .and_then(|u| Url::parse(u).ok())
            .map(|u| url_key(&u))
            .unwrap_or_default()
    }

    fn check_file(&self, cfg: &Value, file: &str, pattern: bool) -> Result<(), String> {
        if file == FILE {
            return Ok(());
        }
        if self.can_list(cfg) && cfg.get("url").is_some() {
            if pattern {
                super::glob::check(file)?;
            }
            let literal = if pattern {
                file.replace(r"\*", "*")
            } else {
                file.to_owned()
            };
            let path = archive::safe_path(&literal, 1024).map_err(|e| e.to_string())?;
            if path == literal {
                return Ok(());
            }
            return Err("unsafe path".into());
        }
        Err(one_file())
    }

    fn retain_listing(&self, provider_state: &Value) -> bool {
        provider_state["archive"]["multi"].as_bool() != Some(false) && provider_state["singleton"] != true
    }

    fn default_files(&self) -> Vec<(String, Value)> {
        vec![(FILE.to_string(), serde_json::json!({"format": "adblock"}))]
    }

    fn can_list(&self, cfg: &Value) -> bool {
        matches!(
            cfg.get("archive").and_then(Value::as_str),
            None | Some("auto" | "tar" | "gzip")
        )
    }

    fn fixed_file_for(&self, cfg: &Value) -> Option<&'static str> {
        if cfg["archive"] == "tar" { None } else { Some(FILE) }
    }

    fn default_files_for(&self, cfg: &Value) -> Vec<(String, Value)> {
        if cfg["archive"] == "tar" {
            Vec::new()
        } else {
            self.default_files()
        }
    }

    fn fixed_file(&self) -> Option<&'static str> {
        Some(FILE)
    }

    fn pause_scope(&self, cfg: &Value) -> String {
        pause_scope_of(cfg.get("url").and_then(Value::as_str).unwrap_or_default())
    }

    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        let c: Config = super::parse_config(cfg)?;
        c.archive_limits.validate().map_err(|e| e.to_string())?;
        if c.archive == Format::Zip {
            return Err(archive::refuse(archive::ArchiveRefusal::ZipUnsupported, "").to_string());
        }
        check_feed_url(&c.url)?;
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
                    | "range"
                    | "if-none-match"
                    | "if-modified-since"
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
        compile_regex(c.date_line_regex.as_deref())?;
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
        let cfg: Config = super::config_of(cfg)?;
        let url = check_feed_url(&cfg.url).map_err(|e| CheckError::Failed(anyhow::anyhow!(e)))?;
        let re = compile_regex(cfg.date_line_regex.as_deref())
            .map_err(|e| CheckError::Failed(anyhow::anyhow!(e)))?;
        cfg.archive_limits.validate().map_err(CheckError::Failed)?;
        let previous = state.and_then(members::State::parse);
        if let Some(previous) = &previous {
            let mut req = base_get(&url, &cfg.headers)?;
            let conditional = previous.target_hash.is_some()
                && previous.matches(feeds)
                && (previous.etag.is_some() || previous.last_modified.is_some());
            if conditional {
                if let Some(etag) = &previous.etag {
                    req = req.header("if-none-match", etag)?;
                }
                if let Some(date) = &previous.last_modified {
                    req = req.header("if-modified-since", date)?;
                }
            }
            let mut resp = self.send(ctx, req).await?;
            if conditional && resp.status == http::StatusCode::NOT_MODIFIED {
                if previous.target_hash.as_ref() == Some(&target_hash(&resp)) {
                    return Ok(previous.unchanged(feeds));
                }
                resp.discard();
                resp = self.send(ctx, base_get(&url, &cfg.headers)?).await?;
            }
            if resp.status != http::StatusCode::OK {
                return Err(missing_or_bad(&resp));
            }
            let full = full_from(ctx, &cfg, resp, re.as_ref()).await?;
            let mut result = if full.kind != Format::None {
                members::check(ctx, &cfg, full, feeds).await?
            } else {
                let last = feeds
                    .iter()
                    .find(|f| f.file == FILE)
                    .and_then(|f| f.last.as_ref());
                let prev = last
                    .and_then(|l| serde_json::from_value(l.state.clone()).ok())
                    .unwrap_or_default();
                plain_result(feeds, Ok(self.outcome(ctx, full, None, &prev, "full")), true)
            };
            if previous.multi && !self.retain_listing(&result.state) {
                // Apply the singleton selection once. Core clears the old browsable
                // listing with this same generation-checked write.
                result.listing = Some(super::Listing {
                    files: vec![FILE.into()],
                    whole: true,
                });
            }
            return Ok(result);
        }
        let replaced_listing = state.is_some_and(|s| s["replaced_listing"] == true);
        let response = feeds.iter().find(|f| f.file == FILE);
        let transfer = self
            .check_one(
                ctx,
                &cfg,
                &url,
                re.as_ref(),
                response.and_then(|f| f.last.as_ref()),
            )
            .await;
        match transfer {
            Ok(Transfer::Archive(full)) => members::check(ctx, &cfg, full, feeds).await,
            Ok(Transfer::File(out)) => Ok(plain_result(feeds, Ok(out), replaced_listing)),
            Err(error)
                if replaced_listing
                    || response.is_none()
                    || !matches!(cfg.archive, Format::None | Format::Auto) =>
            {
                Err(error)
            }
            Err(error) => Ok(plain_result(feeds, Err(error), false)),
        }
    }
}

fn plain_result(
    feeds: &[FileCheck],
    out: Result<CheckOutcome, CheckError>,
    replaced_listing: bool,
) -> ProviderCheck {
    let confirmed = out.is_ok();
    let mut result = Some(out);
    ProviderCheck {
        state: if confirmed {
            serde_json::json!({"singleton":true, "replaced_listing":replaced_listing})
        } else {
            serde_json::json!({})
        },
        listing: None,
        files: feeds
            .iter()
            .map(|f| {
                let out = (f.file == FILE)
                    .then(|| result.take())
                    .flatten()
                    .unwrap_or_else(|| {
                        Err(if replaced_listing {
                            CheckError::Missing
                        } else {
                            CheckError::Failed(anyhow::anyhow!(one_file()))
                        })
                    });
                (f.file.clone(), out)
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests;
