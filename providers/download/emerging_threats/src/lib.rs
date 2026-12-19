//! `emerging_threats` download module: Proofpoint's Emerging Threats Open Suricata rulesets
//! (`https://rules.emergingthreats.net/OPEN_download_instructions.html`).
//!
//! - **Config:** `{suricata_version: "8.0.7", base_url?, archive_limits?}`.
//! - **Files:** discovers every regular member in `open/suricata-<version>/emerging.rules.tar.gz`.
//!   Feeds may read members as `suricata` (default) or `plain` (e.g. `rules/compromised-ips.txt`).
//! - **Check:** polls `open/suricata-<version>/version.txt` with conditional GET first so unchanged
//!   checks never download the rules tarball; when the version changes (or a newly selected member
//!   needs content), fetches `emerging.rules.tar.gz`, verifies its MD5 against
//!   `emerging.rules.tar.gz.md5`, extracts selected members via [`picket_provider_sdk::download::archive`],
//!   and compares each member's SHA-256 against its previous run.
//! - **Rate limits:** honours valid future `Retry-After` headers on `429`/`503` and applies
//!   Emerging Threats' documented 30-minute cooldown when `429` arrives without a valid future
//!   `Retry-After`.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code may use convenience path/clock checks and discard setup results"
    )
)]

pub mod md5;

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use picket_provider_sdk::download::archive::{self, Format, Limits};
use picket_provider_sdk::download::http::{
    HEAD_COST, HttpError, Req, Resp, bad_status, check_url, etag_of, last_modified_of, url_key,
    url_key_digest,
};
use picket_provider_sdk::download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FeedFormat, FileCheck, Listing, Normalized, ProviderCheck,
    config_of, dates, parse_config, schema_of,
};

/// Proofpoint's published ET Open rules host.
pub const DEFAULT_BASE_URL: &str = "https://rules.emergingthreats.net";
/// Default Suricata engine version requested from Emerging Threats, matching Picket's supported
/// Suricata >= 8.0.7 target.
pub const DEFAULT_SURICATA_VERSION: &str = "8.0.7";
/// Cooldown applied when ET returns `HTTP 429` without a `Retry-After` header (ET OPEN download
/// instructions specify a 30-minute cooldown).
pub const RATE_LIMIT_COOLDOWN: jiff::SignedDuration = jiff::SignedDuration::from_mins(30);

const MAX_VERSION_BYTES: usize = 64;
const MAX_MD5_BYTES: usize = 256;
const MAX_VERSION_PARAM: usize = 32;

fn default_suricata_version() -> String {
    DEFAULT_SURICATA_VERSION.to_string()
}

/// An `emerging_threats` feed provider's settings.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Suricata engine version sent to Emerging Threats (`open/suricata-<version>/...`).
    #[serde(default = "default_suricata_version")]
    pub suricata_version: String,
    /// Optional `https://` base URL; null = `https://rules.emergingthreats.net`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Limits for reading the rules archive.
    #[serde(default)]
    pub archive_limits: Limits,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            suricata_version: default_suricata_version(),
            base_url: None,
            archive_limits: Limits::default(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ruleset_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version_etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version_last_modified: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    archive_etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    archive_last_modified: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    archive_md5: Option<String>,
    #[serde(default)]
    versions: BTreeMap<String, String>,
    #[serde(default)]
    missing: BTreeSet<String>,
}

impl State {
    fn parse(state: &Value) -> Option<Self> {
        serde_json::from_value(state.clone()).ok()
    }

    fn matches(&self, feeds: &[FileCheck]) -> bool {
        feeds.iter().all(|f| {
            self.missing.contains(&f.file)
                || self
                    .versions
                    .get(&f.file)
                    .zip(f.last.as_ref())
                    .is_some_and(|(v, l)| Some(v.as_str()) == archive::content_hash(l))
        })
    }

    fn unchanged(&self, feeds: &[FileCheck], bytes: u64, method: &'static str) -> ProviderCheck {
        let mut remaining_bytes = bytes;
        ProviderCheck {
            state: serde_json::to_value(self).unwrap_or(Value::Null),
            listing: None,
            files: feeds
                .iter()
                .map(|f| {
                    let out = if self.missing.contains(&f.file) {
                        Err(CheckError::Missing)
                    } else {
                        let charge = remaining_bytes;
                        remaining_bytes = 0;
                        Ok(CheckOutcome::Unchanged {
                            state: None,
                            observed: vec![],
                            bytes: charge,
                            method,
                        })
                    };
                    (f.file.clone(), out)
                })
                .collect(),
        }
    }
}

/// Validates a Suricata version string (e.g. `"8.0.7"` or `"7.0.3"`): 2 to 4 dot-separated
/// numeric segments, at most 32 bytes.
pub fn check_suricata_version(raw: &str) -> Result<String, String> {
    let v = raw.trim();
    if v.is_empty() || v.len() > MAX_VERSION_PARAM {
        return Err(format!(
            "suricata_version must be 1–{MAX_VERSION_PARAM} characters (e.g. {DEFAULT_SURICATA_VERSION:?})"
        ));
    }
    let parts: Vec<&str> = v.split('.').collect();
    if !(2..=4).contains(&parts.len())
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "suricata_version must be a dotted numeric version (e.g. {DEFAULT_SURICATA_VERSION:?})"
        ));
    }
    Ok(v.to_string())
}

/// Validates an optional `base_url` override: `https://`, no userinfo, no query, no fragment.
pub fn check_base_url(raw: &str) -> Result<Url, String> {
    let u = check_url(raw)?;
    if u.query().is_some() {
        return Err("base_url can't have a ?query".into());
    }
    if u.fragment().is_some() {
        return Err("base_url can't have a #fragment".into());
    }
    Ok(u)
}

/// Parses an Emerging Threats `version.txt` body (a short version token such as `"11360"`).
pub fn parse_version(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err("version.txt did not contain a valid ruleset version".into());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err("version.txt contained unexpected characters".into());
    }
    Ok(trimmed.to_string())
}

/// Parses an Emerging Threats `.md5` sidecar (`<32 hex>` or `<32 hex>  <filename>`).
pub fn parse_md5(text: &str) -> Result<String, String> {
    let token = text
        .split_whitespace()
        .next()
        .ok_or_else(|| "empty .md5 checksum file".to_string())?;
    if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid .md5 checksum file".into());
    }
    Ok(token.to_ascii_lowercase())
}

/// Computes the cooldown deadline for a `429` or `503` response: honours a valid `Retry-After`,
/// and defaults to ET's 30-minute cooldown when `429` arrives without one.
pub fn cooldown_from(status: u16, retry_after: Option<&str>, now: Timestamp) -> Option<Timestamp> {
    if !matches!(status, 429 | 503) {
        return None;
    }
    if let Some(until) = retry_after
        .and_then(|v| dates::retry_after(v, now))
        .and_then(|u| dates::bound_cooldown(u, now))
    {
        return Some(until);
    }
    if status == 429 {
        return now
            .checked_add(RATE_LIMIT_COOLDOWN)
            .ok()
            .and_then(|u| dates::bound_cooldown(u, now));
    }
    None
}

fn urls_for(cfg: &Config) -> Result<(Url, Url, Url), String> {
    let version = check_suricata_version(&cfg.suricata_version)?;
    let base = check_base_url(cfg.base_url.as_deref().unwrap_or(DEFAULT_BASE_URL))?;
    let prefix = base.as_str().trim_end_matches('/');
    let dir = format!("{prefix}/open/suricata-{version}");
    let version_url = Url::parse(&format!("{dir}/version.txt")).map_err(|e| format!("invalid url: {e}"))?;
    let archive_url =
        Url::parse(&format!("{dir}/emerging.rules.tar.gz")).map_err(|e| format!("invalid url: {e}"))?;
    let md5_url =
        Url::parse(&format!("{dir}/emerging.rules.tar.gz.md5")).map_err(|e| format!("invalid url: {e}"))?;
    Ok((version_url, archive_url, md5_url))
}

#[derive(Default)]
pub struct Module;

impl Module {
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
        if let Some(until) = cooldown_from(resp.status.as_u16(), resp.header("retry-after"), now) {
            resp.discard();
            ctx.note_cooldown(until);
            return Err(CheckError::RateLimited { until });
        }
        Ok(resp)
    }

    async fn read_limited(ctx: &Ctx, resp: Resp, limit: usize) -> Result<Vec<u8>, CheckError> {
        tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => Err(HttpError::Cancelled.into()),
            bytes = resp.bytes_limited(limit) => Ok(bytes?.to_vec()),
        }
    }
}

enum VersionProbe {
    Unchanged {
        bytes: u64,
        method: &'static str,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    FetchArchive {
        version: Option<String>,
        version_etag: Option<String>,
        version_last_modified: Option<String>,
        /// True when `version.txt` returned 404/410, so the archive GET may use conditional headers.
        conditional_archive: bool,
    },
}

impl Module {
    async fn probe_version(
        &self,
        ctx: &Ctx,
        version_url: &Url,
        previous: Option<&State>,
        all_confirmed: bool,
    ) -> Result<VersionProbe, CheckError> {
        let mut req = Req::get(version_url.clone());
        if all_confirmed && let Some(prev) = previous {
            if let Some(etag) = &prev.version_etag {
                req = req.header("if-none-match", etag)?;
            }
            if let Some(lm) = &prev.version_last_modified {
                req = req.header("if-modified-since", lm)?;
            }
        }
        let resp = self.send(ctx, req).await?;
        match resp.status {
            http::StatusCode::NOT_MODIFIED if all_confirmed => Ok(VersionProbe::Unchanged {
                bytes: HEAD_COST,
                method: "conditional",
                etag: previous.and_then(|p| p.version_etag.clone()),
                last_modified: previous.and_then(|p| p.version_last_modified.clone()),
            }),
            http::StatusCode::OK => {
                if resp.is_html() {
                    return Err(CheckError::from(HttpError::Refused(
                        "the server answered version.txt with text/html (a captive portal or an error page)"
                            .into(),
                    )));
                }
                let etag = etag_of(&resp);
                let lm = last_modified_of(&resp).map(|(s, _)| s);
                let bytes = Self::read_limited(ctx, resp, MAX_VERSION_BYTES).await?;
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| CheckError::Failed(anyhow::anyhow!("version.txt is not valid UTF-8")))?;
                let version = parse_version(text).map_err(|e| CheckError::Failed(anyhow::anyhow!(e)))?;
                if all_confirmed
                    && previous.and_then(|p| p.ruleset_version.as_deref()) == Some(version.as_str())
                {
                    return Ok(VersionProbe::Unchanged {
                        bytes: bytes.len() as u64 + HEAD_COST,
                        method: "version",
                        etag,
                        last_modified: lm,
                    });
                }
                Ok(VersionProbe::FetchArchive {
                    version: Some(version),
                    version_etag: etag,
                    version_last_modified: lm,
                    conditional_archive: false,
                })
            }
            http::StatusCode::NOT_FOUND | http::StatusCode::GONE => Ok(VersionProbe::FetchArchive {
                version: None,
                version_etag: None,
                version_last_modified: None,
                conditional_archive: all_confirmed,
            }),
            _ => Err(bad_status(&resp)),
        }
    }

    async fn fetch_md5(&self, ctx: &Ctx, md5_url: &Url) -> Result<String, CheckError> {
        let resp = self.send(ctx, Req::get(md5_url.clone())).await?;
        if resp.status != http::StatusCode::OK {
            return Err(bad_status(&resp));
        }
        if resp.is_html() {
            return Err(CheckError::from(HttpError::Refused(
                "the server answered .md5 with text/html (a captive portal or an error page)".into(),
            )));
        }
        let bytes = Self::read_limited(ctx, resp, MAX_MD5_BYTES).await?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            CheckError::Failed(anyhow::anyhow!("emerging.rules.tar.gz.md5 is not valid UTF-8"))
        })?;
        parse_md5(text).map_err(|e| CheckError::Failed(anyhow::anyhow!(e)))
    }
}

#[async_trait::async_trait]
impl DownloadModule for Module {
    fn id(&self) -> &'static str {
        "emerging_threats"
    }

    fn config_schema(&self) -> schemars::Schema {
        schema_of::<Config>()
    }

    fn location(&self, cfg: &Value) -> String {
        let parsed: Config = serde_json::from_value(cfg.clone()).unwrap_or_default();
        urls_for(&parsed)
            .map(|(_, archive_url, _)| url_key(&archive_url))
            .unwrap_or_default()
    }

    fn lists_files(&self) -> bool {
        true
    }

    fn check_file(&self, _cfg: &Value, file: &str, pattern: bool) -> Result<(), String> {
        archive::check_member_path(file, pattern)
    }

    fn formats(&self) -> &'static [FeedFormat] {
        &[FeedFormat::Suricata, FeedFormat::Plain]
    }

    fn default_feed(&self) -> Value {
        serde_json::json!({"format": "suricata"})
    }

    fn pause_scope(&self, cfg: &Value) -> String {
        let base = cfg
            .get("base_url")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_BASE_URL);
        Url::parse(base).map_or_else(
            |_| self.id().to_string(),
            |u| format!("http:{}", u.origin().ascii_serialization()),
        )
    }

    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        let mut c: Config = parse_config(cfg)?;
        c.suricata_version = check_suricata_version(&c.suricata_version)?;
        if let Some(base) = &c.base_url {
            check_base_url(base)?;
        }
        c.archive_limits.validate().map_err(|e| e.to_string())?;
        let mut normalized = cfg.clone();
        if let Some(obj) = normalized.as_object_mut()
            && obj.contains_key("suricata_version")
        {
            obj.insert("suricata_version".into(), Value::String(c.suricata_version));
        }
        Ok(Normalized {
            config: normalized,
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
        let cfg: Config = config_of(cfg)?;
        cfg.archive_limits.validate().map_err(CheckError::Failed)?;
        let (version_url, archive_url, md5_url) =
            urls_for(&cfg).map_err(|e| CheckError::Failed(anyhow::anyhow!(e)))?;
        // Store only a digest of the canonical archive URL so a mirror path containing a
        // resolved `${secret:...}` reference never lands in provider state.
        let source = url_key_digest(&archive_url);
        let previous = state
            .and_then(State::parse)
            .filter(|p| p.source.as_deref() == Some(source.as_str()));
        let all_confirmed = previous.as_ref().is_some_and(|p| p.matches(feeds));

        let probe = self
            .probe_version(ctx, &version_url, previous.as_ref(), all_confirmed)
            .await?;
        let (version, version_etag, version_last_modified, conditional_archive) = match probe {
            VersionProbe::Unchanged {
                bytes,
                method,
                etag,
                last_modified,
            } => {
                let mut kept = previous.unwrap_or_default();
                if etag.is_some() {
                    kept.version_etag = etag;
                }
                if last_modified.is_some() {
                    kept.version_last_modified = last_modified;
                }
                return Ok(kept.unchanged(feeds, bytes, method));
            }
            VersionProbe::FetchArchive {
                version,
                version_etag,
                version_last_modified,
                conditional_archive,
            } => (version, version_etag, version_last_modified, conditional_archive),
        };

        let mut req = Req::get(archive_url);
        if conditional_archive && let Some(prev) = &previous {
            if let Some(etag) = &prev.archive_etag {
                req = req.header("if-none-match", etag)?;
            }
            if let Some(lm) = &prev.archive_last_modified {
                req = req.header("if-modified-since", lm)?;
            }
        }
        let resp = self.send(ctx, req).await?;
        if conditional_archive && resp.status == http::StatusCode::NOT_MODIFIED {
            return Ok(previous
                .unwrap_or_default()
                .unchanged(feeds, HEAD_COST, "conditional"));
        }
        if resp.status != http::StatusCode::OK {
            return Err(bad_status(&resp));
        }
        if resp.is_html() {
            return Err(CheckError::from(HttpError::Refused(
                "the server answered with text/html (a captive portal or an error page)".into(),
            )));
        }
        let archive_etag = etag_of(&resp);
        let archive_lm = last_modified_of(&resp);
        let max_compressed = cfg.archive_limits.compressed_bytes;
        let mut writer = ctx.stage_file().await?;
        let mut hasher = md5::Md5::new(); // NOSONAR: Emerging Threats Open publishes MD5 sidecars for transfer integrity over HTTPS
        resp.stream_checked(&mut writer, &ctx.cancel, |chunk, total| {
            if total > max_compressed {
                return Err(HttpError::Refused(
                    archive::compressed_too_large(max_compressed).to_string(),
                ));
            }
            hasher.update(chunk);
            Ok(())
        })
        .await?;
        let staged_archive = writer.finish().await?;
        let transfer_bytes = staged_archive.size();
        let actual_md5 = hasher.finalize_hex();

        let expected_md5 = self.fetch_md5(ctx, &md5_url).await?;
        if actual_md5 != expected_md5 {
            drop(staged_archive);
            return Err(CheckError::Failed(anyhow::anyhow!(
                "emerging.rules.tar.gz MD5 mismatch: expected {expected_md5}, got {actual_md5}"
            )));
        }

        let needed: BTreeSet<_> = feeds.iter().map(|f| f.file.clone()).collect();
        let extracted =
            archive::extract_staged(ctx, staged_archive, Format::Tar, &cfg.archive_limits, needed).await?;
        let exact = archive_lm.as_ref().map(|(_, t)| *t);
        let outcomes = archive::build_outcomes(ctx, transfer_bytes, exact, extracted.staged, feeds)?;
        // If `version.txt` advanced ahead of CDN propagation of `emerging.rules.tar.gz`, the
        // archive MD5 still matches the previous run: keep the previous version metadata so the
        // next check retries instead of latching the new version onto stale archive bytes.
        let stale_archive = version.is_some()
            && previous
                .as_ref()
                .and_then(|p| p.archive_md5.as_deref())
                .is_some_and(|prev_md5| prev_md5 == actual_md5)
            && previous
                .as_ref()
                .and_then(|p| p.ruleset_version.as_deref())
                .is_some_and(|prev_ver| Some(prev_ver) != version.as_deref());
        let (ruleset_version, version_etag, version_last_modified) = if stale_archive {
            let prev = previous.as_ref();
            (
                prev.and_then(|p| p.ruleset_version.clone()),
                prev.and_then(|p| p.version_etag.clone()),
                prev.and_then(|p| p.version_last_modified.clone()),
            )
        } else {
            (version, version_etag, version_last_modified)
        };
        let new_state = State {
            source: Some(source),
            ruleset_version,
            version_etag,
            version_last_modified,
            archive_etag,
            archive_last_modified: archive_lm.map(|(s, _)| s),
            archive_md5: Some(actual_md5),
            versions: outcomes.versions,
            missing: outcomes.missing,
        };
        Ok(ProviderCheck {
            state: serde_json::to_value(&new_state).unwrap_or(Value::Null),
            files: outcomes.files,
            listing: Some(Listing {
                files: extracted.names,
                whole: true,
            }),
        })
    }
}

#[cfg(test)]
mod tests;
