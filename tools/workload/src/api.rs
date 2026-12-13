//! Core's UI API and `/metrics`, as the harness uses them. Everything core-specific about
//! requests (paths, the sign-in, the `X-Picket-UI` header, body shapes) is in this file, so an API
//! change is one edit here.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// A query value, percent-encoded but for unreserved characters.
fn query_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Clone)]
enum Auth {
    Basic,
    Session(String),
}

#[derive(Clone)]
pub struct Core {
    /// The administration port: the UI API and `/healthz`.
    pub base: String,
    /// The metrics port's base URL (`/metrics`).
    metrics_base: String,
    password: String,
    http: reqwest::Client,
    auth: Arc<Mutex<Option<Auth>>>,
    /// Each manual feed's file version as the last save left it (the next save's base).
    versions: Arc<Mutex<HashMap<String, String>>>,
}

impl Core {
    pub fn new(web_port: u16, metrics_port: u16, password: &str) -> Result<Self> {
        let http = crate::tls::http_client_builder()
            // Core's managed certificate is from its own LAN CA; the harness talks to it on
            // loopback only.
            .tls_danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Self {
            base: format!("https://127.0.0.1:{web_port}"),
            metrics_base: format!("https://127.0.0.1:{metrics_port}"),
            password: password.to_string(),
            http,
            auth: Arc::default(),
            versions: Arc::default(),
        })
    }

    /// Every request, `/metrics` included, to plain HTTP on `web_port`.
    #[cfg(test)]
    pub fn new_http_for_test(web_port: u16) -> Result<Self> {
        let http = crate::tls::http_client_builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            base: format!("http://127.0.0.1:{web_port}"),
            metrics_base: format!("http://127.0.0.1:{web_port}"),
            password: "test".to_string(),
            http,
            auth: Arc::default(),
            versions: Arc::default(),
        })
    }

    /// Signs in as `admin` on current builds. Older builds advertise Basic authentication.
    async fn sign_in(&self) -> Result<Auth> {
        let r = self
            .http
            .post(format!("{}/api/ui/v1/session", self.base))
            .header("X-Picket-UI", "1")
            .json(&json!({"user": "admin", "password": self.password}))
            .send()
            .await?;
        let st = r.status();
        if st == StatusCode::UNAUTHORIZED
            && r.headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split_ascii_whitespace().next())
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"))
        {
            return Ok(Auth::Basic);
        }
        let cookie = r
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(|v| v.trim().to_string());
        match cookie {
            Some(cookie) if st.is_success() => Ok(Auth::Session(cookie)),
            _ => bail!("POST /session: {st} {}", r.text().await.unwrap_or_default()),
        }
    }

    async fn authentication(&self) -> Result<Auth> {
        let held = self.auth.lock().ok().and_then(|g| g.clone());
        if let Some(auth) = held {
            return Ok(auth);
        }
        let auth = self.sign_in().await?;
        if let Ok(mut held) = self.auth.lock() {
            *held = Some(auth.clone());
        }
        Ok(auth)
    }

    async fn req(&self, method: Method, path: &str) -> Result<reqwest::RequestBuilder> {
        let request = self
            .http
            .request(method, format!("{}/api/ui/v1{path}", self.base))
            .header("X-Picket-UI", "1");
        Ok(match self.authentication().await? {
            Auth::Basic => request.basic_auth("admin", Some(&self.password)),
            Auth::Session(cookie) => request.header(reqwest::header::COOKIE, cookie),
        })
    }

    /// Forgets the session after a `401` (it ended: idle, or its lifetime), so the next request
    /// signs in again. True when the caller should send its request once more.
    fn ended(&self, st: StatusCode, retried: bool) -> bool {
        if st != StatusCode::UNAUTHORIZED || retried {
            return false;
        }
        if let Ok(mut held) = self.auth.lock()
            && matches!(&*held, Some(Auth::Session(_)))
        {
            *held = None;
            return true;
        }
        false
    }

    pub async fn healthy(&self) -> bool {
        matches!(
            self.http.get(format!("{}/healthz", self.base)).send().await,
            Ok(r) if r.status().is_success()
        )
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        let mut retried = false;
        loop {
            let r = self.req(Method::GET, path).await?.send().await?;
            let st = r.status();
            if self.ended(st, retried) {
                retried = true;
                continue;
            }
            let v: Value = r.json().await.unwrap_or(Value::Null);
            if !st.is_success() {
                bail!("GET {path}: {st} {v}");
            }
            return Ok(v);
        }
    }

    pub async fn send(&self, method: Method, path: &str, body: &Value) -> Result<Value> {
        let mut retried = false;
        loop {
            let r = self.req(method.clone(), path).await?.json(body).send().await?;
            let st = r.status();
            if self.ended(st, retried) {
                retried = true;
                continue;
            }
            let v: Value = r.json().await.unwrap_or(Value::Null);
            if !st.is_success() {
                bail!("{method} {path}: {st} {v}");
            }
            return Ok(v);
        }
    }

    /// Creates an entity, or replaces it when it exists.
    pub async fn put_entity(&self, kind: &str, id: &str, body: Value) -> Result<()> {
        let r = self
            .req(Method::POST, &format!("/{kind}"))
            .await?
            .json(&body)
            .send()
            .await?;
        if r.status() == StatusCode::CONFLICT {
            self.send(Method::PUT, &format!("/{kind}/{id}"), &body).await?;
            return Ok(());
        }
        let st = r.status();
        if !st.is_success() {
            bail!("POST /{kind} ({id}): {st} {}", r.text().await.unwrap_or_default());
        }
        Ok(())
    }

    /// Merges `patch` into an entity (read, merge the top-level keys, write).
    pub async fn patch_entity(&self, kind: &str, id: &str, patch: Value) -> Result<()> {
        let mut cur = self.get(&format!("/{kind}/{id}")).await?;
        if let (Some(c), Some(p)) = (cur.as_object_mut(), patch.as_object()) {
            for (k, v) in p {
                c.insert(k.clone(), v.clone());
            }
        }
        self.send(Method::PUT, &format!("/{kind}/{id}"), &cur).await?;
        Ok(())
    }

    /// A manual feed in `format` (`plain` names match their subdomains too).
    pub async fn manual_feed(&self, id: &str, format: &str, category: &str) -> Result<()> {
        let mut body = json!({"id": id, "name": id, "format": format, "category": category});
        if format == "plain" {
            body["format_options"] = json!({"domains_as": "subdomains"});
        }
        self.put_entity("feeds", id, body).await
    }

    /// Saves a manual feed's file (the manual equivalent of a download: core ingests it as it
    /// would a downloaded file). Returns the file's new version, or `None` when unchanged.
    pub async fn save_file(&self, feed: &str, content: &str) -> Result<Option<String>> {
        let known = self.versions.lock().ok().and_then(|g| g.get(feed).cloned());
        let base = match known {
            Some(v) => Value::String(v),
            // `404` while the feed has no file yet: the first save names no base.
            None => {
                let r = self
                    .req(Method::GET, &format!("/feeds/{feed}/file"))
                    .await?
                    .send()
                    .await?;
                match r.status() {
                    StatusCode::NOT_FOUND => Value::Null,
                    st if st.is_success() => r
                        .json::<Value>()
                        .await?
                        .get("version")
                        .cloned()
                        .unwrap_or(Value::Null),
                    st => bail!("GET /feeds/{feed}/file: {st}"),
                }
            }
        };
        // Older builds take a JSON body. Session-based builds take the file as text.
        let path = format!("/feeds/{feed}/file");
        let request = match self.authentication().await? {
            Auth::Basic => self
                .req(Method::PUT, &path)
                .await?
                .json(&json!({"content": content, "base_version": base})),
            Auth::Session(_) => {
                let path = match base.as_str() {
                    Some(base) => format!("{path}?base_version={}", query_value(base)),
                    None => path,
                };
                self.req(Method::PUT, &path)
                    .await?
                    .header(reqwest::header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(content.to_string())
            }
        };
        let r = request
            .send()
            .await
            .with_context(|| format!("saving {feed}'s file"))?;
        let st = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if !st.is_success() {
            bail!("saving {feed}'s file: PUT /feeds/{feed}/file: {st} {v}");
        }
        let version = v.get("version").and_then(Value::as_str).map(str::to_string);
        if let (Some(ver), Ok(mut g)) = (&version, self.versions.lock()) {
            g.insert(feed.to_string(), ver.clone());
        }
        if v.get("changed") == Some(&Value::Bool(false)) {
            return Ok(None);
        }
        Ok(version)
    }

    /// The feed's newest run: (id, version, status).
    pub async fn newest_run(&self, feed: &str) -> Result<Option<(i64, Option<String>, Option<String>)>> {
        let v = self.get(&format!("/feeds/{feed}/runs?limit=1")).await?;
        Ok(v["items"].as_array().and_then(|a| a.first()).map(|r| {
            (
                r["id"].as_i64().unwrap_or(0),
                r["version"].as_str().map(str::to_string),
                r["status"].as_str().map(str::to_string),
            )
        }))
    }

    pub async fn feed_busy(&self, feed: &str) -> Result<bool> {
        let v = self.get(&format!("/feeds/{feed}/status")).await?;
        Ok(v["busy"].as_bool().unwrap_or(true))
    }

    /// A bundle's (building, head, built_at, stats).
    pub async fn bundle_status(&self, bundle: &str) -> Result<BundleStatus> {
        let v = self.get(&format!("/bundles/{bundle}/status")).await?;
        Ok(BundleStatus {
            building: v["building"].as_bool().unwrap_or(false),
            status: v["status"].as_str().unwrap_or_default().to_string(),
            head: v["head"].as_str().map(str::to_string),
            built_at: v["built_at"].as_str().map(str::to_string),
            stats: v.get("stats").cloned().unwrap_or(Value::Null),
        })
    }

    pub async fn metrics_body(&self) -> Result<String> {
        let r = self
            .http
            .get(format!("{}/metrics", self.metrics_base))
            .send()
            .await?;
        let st = r.status();
        let body = r.text().await?;
        if !st.is_success() {
            bail!("GET /metrics: {st}");
        }
        Ok(body)
    }

    /// `/metrics`, the series whose family starts with one of `families`, as
    /// `name{labels}` → value.
    pub async fn metrics(&self, families: &[&str]) -> Result<BTreeMap<String, f64>> {
        let body = self.metrics_body().await?;
        let mut out = BTreeMap::new();
        for line in body.lines() {
            if line.starts_with('#') {
                continue;
            }
            let Some((series, value)) = line.rsplit_once(' ') else {
                continue;
            };
            if !families.iter().any(|f| series.starts_with(f)) {
                continue;
            }
            if let Ok(v) = value.parse::<f64>()
                && v.is_finite()
            {
                out.insert(series.to_string(), v);
            }
        }
        Ok(out)
    }

    /// The sum of every series of `family` (all labels), returning `Ok(None)` when the metric
    /// family is absent and `Err` on malformed, non-finite, or negative counter values.
    pub async fn metric_counter_sum(&self, family: &str) -> Result<Option<f64>> {
        let body = self.metrics_body().await?;
        parse_metric_counter_sum(&body, family)
    }
}

/// Parses a Prometheus text exposition body and sums all non-negative finite counter series
/// belonging to `family`. Returns `Ok(None)` when no series for `family` is present, and `Err`
/// if any matching series has a missing, unparseable, non-finite, or negative value.
pub fn parse_metric_counter_sum(body: &str, family: &str) -> Result<Option<f64>> {
    let prefix = format!("{family}{{");
    let mut sum = 0.0_f64;
    let mut matched = 0usize;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (series, rest) = if let Some(brace_end) = trimmed.find('}') {
            (&trimmed[..=brace_end], trimmed[brace_end + 1..].trim_start())
        } else if let Some(ws) = trimmed.find(char::is_whitespace) {
            (&trimmed[..ws], trimmed[ws..].trim_start())
        } else {
            (trimmed, "")
        };
        if series != family && !series.starts_with(&prefix) {
            continue;
        }
        let Some(value_tok) = rest.split_whitespace().next() else {
            bail!("metrics family {family}: missing value");
        };
        let v: f64 = value_tok
            .parse()
            .with_context(|| format!("metrics family {family}: invalid counter value"))?;
        if !v.is_finite() || v < 0.0 {
            bail!("metrics family {family}: non-finite or negative counter value");
        }
        sum += v;
        if !sum.is_finite() {
            bail!("metrics family {family}: counter sum overflow");
        }
        matched += 1;
    }
    if matched == 0 { Ok(None) } else { Ok(Some(sum)) }
}

#[derive(Clone, Debug, Default)]
pub struct BundleStatus {
    pub building: bool,
    pub status: String,
    pub head: Option<String>,
    pub built_at: Option<String>,
    pub stats: Value,
}

/// Publication of the delivery object carrying the edge's target heads. Current core can
/// publish a new manifest without changing its config; older builds publish the config itself.
/// A present but unavailable manifest timestamp must not fall back to a stale config timestamp.
pub fn delivery_published_us(status: &Value) -> Option<i64> {
    let timestamp = status
        .get("manifest_published_at")
        .or_else(|| status.get("config_published_at"))?;
    parse_ts_us(timestamp.as_str()?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryKind {
    Config,
    Manifest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryPublication {
    pub kind: DeliveryKind,
    pub id: String,
    pub published_at_us: i64,
}

/// Keep the object's identity with its publication time. A timestamp alone cannot be
/// attributed to an answer if the publisher replaces its current object in the meantime.
pub fn delivery_publication(status: &Value) -> Option<DeliveryPublication> {
    let (kind, field) = if status.get("manifest_published_at").is_some() {
        (DeliveryKind::Manifest, "manifest")
    } else {
        (DeliveryKind::Config, "config")
    };
    let id = status.get(field)?.as_str()?.to_string();
    if id.is_empty() {
        return None;
    }
    Some(DeliveryPublication {
        kind,
        id,
        published_at_us: delivery_published_us(status)?,
    })
}

/// Microseconds since the Unix epoch of an RFC 3339 UTC timestamp as core stores them
/// (`2026-11-29T11:22:33.123456Z`; fraction optional).
pub fn parse_ts_us(s: &str) -> Option<i64> {
    let s = s.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let y: i64 = d.next()?.parse().ok()?;
    let m: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut t = hms.split(':');
    let hh: i64 = t.next()?.parse().ok()?;
    let mm: i64 = t.next()?.parse().ok()?;
    let ss: i64 = t.next()?.parse().ok()?;
    let mut us: i64 = 0;
    for (i, c) in frac.chars().take(6).enumerate() {
        us += i64::from(c.to_digit(10)?) * 10i64.pow(5 - u32::try_from(i).ok()?);
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 86_400 + hh * 3600 + mm * 60 + ss) * 1_000_000) + us)
}

/// Now, microseconds since the Unix epoch.
#[expect(
    clippy::disallowed_methods,
    reason = "standalone workload harness wall clock without a Clock/jiff dependency"
)]
pub fn now_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    use anyhow::{anyhow, ensure};
    use tokio::process::{Child, Command};

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Result<Self> {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let base = std::env::temp_dir();
            let pid = std::process::id();
            for _ in 0..64 {
                let seq = NEXT.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!("{prefix}-{pid}-{}-{seq}", now_us()));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e).with_context(|| format!("creating temp dir {}", path.display())),
                }
            }
            bail!("could not create a unique temp dir under {}", base.display());
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Free loopback ports for core's administration, edge and downloads ports.
    fn three_free_ports() -> Result<(u16, u16, u16)> {
        // Held together, so the system gives three different ports.
        let held = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").context("binding a loopback port"))
            .collect::<Result<Vec<_>>>()?;
        let port = |i: usize| -> Result<u16> {
            Ok(held[i].local_addr().context("reading a loopback address")?.port())
        };
        Ok((port(0)?, port(1)?, port(2)?))
    }

    async fn stop_child(child: &mut Child, wait: Duration) {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        if let Some(pid) = child.id() {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
        if tokio::time::timeout(wait, child.wait()).await.is_err() {
            let _ = child.kill().await;
        }
    }

    fn read_log(path: &Path) -> String {
        match std::fs::read_to_string(path) {
            Ok(s) if s.trim().is_empty() => "<empty>".to_string(),
            Ok(s) => s,
            Err(e) => format!("<failed to read {}: {e}>", path.display()),
        }
    }

    async fn exercise_core_smoke(child: &mut Child, api: &Core, web_port: u16) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.try_wait().context("checking picket-core process status")? {
                bail!("picket-core exited before /healthz became ready ({status})");
            }
            if api.healthy().await {
                break;
            }
            if Instant::now() >= deadline {
                bail!("timed out waiting for picket-core /healthz on 127.0.0.1:{web_port}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // 1. Sign in and verify cookie-based session auth is negotiated and works for reads.
        let auth = api.authentication().await.context("signing in to picket-core")?;
        ensure!(
            matches!(auth, Auth::Session(_)),
            "expected cookie-based session auth, got Basic auth"
        );
        let session = api.get("/session").await.context("GET /session")?;
        ensure!(
            session.get("user").and_then(Value::as_str) == Some("admin"),
            "unexpected GET /session payload: {session}"
        );

        // 2. Create a manual feed.
        api.manual_feed("smoke-manual", "plain", "privacy")
            .await
            .context("creating manual feed smoke-manual")?;

        // 3. Initial upload via raw text/plain body.
        let v1 = api
            .save_file("smoke-manual", "one.example\n")
            .await
            .context("uploading initial manual feed contents")?
            .ok_or_else(|| anyhow!("initial save_file returned None (expected a version)"))?;
        ensure!(!v1.is_empty(), "initial save_file returned an empty version");

        // 4. Subsequent upload with different contents exercises base_version, session cookie,
        // X-Picket-UI: 1, and raw text/plain upload.
        let v2 = api
            .save_file("smoke-manual", "one.example\ntwo.example\n")
            .await
            .context("uploading updated manual feed contents")?
            .ok_or_else(|| anyhow!("second save_file returned None (expected a new version)"))?;
        ensure!(!v2.is_empty(), "second save_file returned an empty version");
        ensure!(
            v2 != v1,
            "expected updated manual feed version to differ from initial version {v1:?}"
        );

        // 5. Re-uploading identical contents reports changed: false -> Ok(None).
        let unchanged = api
            .save_file("smoke-manual", "one.example\ntwo.example\n")
            .await
            .context("uploading unchanged manual feed contents")?;
        ensure!(
            unchanged.is_none(),
            "expected unchanged save_file to return None, got {unchanged:?}"
        );

        Ok(())
    }

    #[test]
    fn delivery_publication_tracks_head_changes_with_an_unchanged_config() {
        let config = "1970-01-01T00:00:01Z";
        let manifest = "1970-01-01T00:00:03Z";
        assert_eq!(
            delivery_published_us(&json!({"config_published_at": config})),
            Some(1_000_000)
        );
        assert_eq!(
            delivery_published_us(&json!({
                "config_published_at": config, "manifest_published_at": manifest
            })),
            Some(3_000_000)
        );
        for unavailable in [Value::Null, json!("invalid")] {
            assert_eq!(
                delivery_published_us(&json!({
                    "config_published_at": config, "manifest_published_at": unavailable
                })),
                None
            );
        }
        assert_eq!(delivery_published_us(&json!({})), None);
    }

    #[test]
    fn publication_identity_and_timestamp_come_from_the_same_channel() {
        let old = json!({"config": "config-a", "config_published_at": "1970-01-01T00:00:01Z"});
        assert_eq!(
            delivery_publication(&old),
            Some(DeliveryPublication {
                kind: DeliveryKind::Config,
                id: "config-a".into(),
                published_at_us: 1_000_000,
            })
        );
        let mut current = old.clone();
        current["manifest"] = json!("manifest-b");
        current["manifest_published_at"] = json!("1970-01-01T00:00:03Z");
        assert_eq!(
            delivery_publication(&current),
            Some(DeliveryPublication {
                kind: DeliveryKind::Manifest,
                id: "manifest-b".into(),
                published_at_us: 3_000_000,
            })
        );
        current["manifest"] = Value::Null;
        assert_eq!(delivery_publication(&current), None);
        current["manifest"] = json!("");
        assert_eq!(delivery_publication(&current), None);
    }

    #[test]
    fn timestamps_parse_to_epoch_microseconds() {
        assert_eq!(parse_ts_us("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_ts_us("1970-01-01T00:00:01.5Z"), Some(1_500_000));
        assert_eq!(
            parse_ts_us("2026-11-29T00:00:00.000001Z"),
            Some(1_795_910_400_000_001)
        );
        assert_eq!(parse_ts_us("2026-11-29T00:00:00+01:00"), None);
    }

    #[tokio::test]
    #[ignore = "runs against a real picket-core binary via PICKET_CORE_BIN"]
    async fn core_http_smoke() -> Result<()> {
        let core_bin = PathBuf::from(
            std::env::var_os("PICKET_CORE_BIN")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| anyhow!("PICKET_CORE_BIN is unset or empty"))?,
        );
        ensure!(
            std::fs::metadata(&core_bin).is_ok_and(|m| m.is_file()),
            "PICKET_CORE_BIN does not point to an existing file: {}",
            core_bin.display()
        );

        let tmp = TempDir::new("picket-workload-smoke")?;
        let core_dir = tmp.path().join("core");
        let log_path = tmp.path().join("core.log");
        let (web_port, edge_port, downloads_port) = three_free_ports()?;

        let init_out = Command::new(&core_bin)
            .args(["init", "--data-dir"])
            .arg(&core_dir)
            .args([
                "--web-port",
                &web_port.to_string(),
                "--edge-port",
                &edge_port.to_string(),
                "--downloads-port",
                &downloads_port.to_string(),
            ])
            .stdin(Stdio::null())
            .output()
            .await
            .with_context(|| format!("running {} init", core_bin.display()))?;
        if !init_out.status.success() {
            bail!(
                "{} init failed ({}):\nstdout:\n{}\nstderr:\n{}",
                core_bin.display(),
                init_out.status,
                String::from_utf8_lossy(&init_out.stdout),
                String::from_utf8_lossy(&init_out.stderr),
            );
        }
        let init_stdout = String::from_utf8_lossy(&init_out.stdout);
        let password = init_stdout
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| anyhow!("no password found in picket-core init stdout:\n{init_stdout}"))?
            .trim()
            .to_string();

        // The smoke test reads no metrics: the export stays off.
        let api = Core::new(web_port, web_port, &password)?;
        let stderr_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| format!("opening {}", log_path.display()))?;
        let mut child = Command::new(&core_bin)
            .args(["run", "--data-dir"])
            .arg(&core_dir)
            .env("PICKET_CLOCK_SYNCED", "1")
            .env("SQLITE_TMPDIR", core_dir.join("tmp"))
            .env("MALLOC_ARENA_MAX", "2")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("starting {} run", core_bin.display()))?;

        let result = exercise_core_smoke(&mut child, &api, web_port).await;
        stop_child(&mut child, Duration::from_secs(5)).await;

        if let Err(err) = result {
            let log = read_log(&log_path);
            bail!(
                "{err:#}\n--- picket-core stderr ({}) ---\n{log}",
                log_path.display()
            );
        }
        Ok(())
    }

    #[test]
    fn parse_metric_counter_sum_distinguishes_absent_valid_and_invalid() {
        let body = concat!(
            "# HELP picket_log_records_total Total log records\n",
            "# TYPE picket_log_records_total counter\n",
            "picket_log_records_total{edge=\"bench\"} 120.5\n",
            "picket_log_records_total{edge=\"bench 2\"} 29.5 1700000000000\n",
            "picket_log_records_total_other 999\n",
            "picket_queries_total 0\n",
        );
        assert_eq!(
            parse_metric_counter_sum(body, "picket_log_records_total").unwrap(),
            Some(150.0)
        );
        assert_eq!(
            parse_metric_counter_sum(body, "picket_queries_total").unwrap(),
            Some(0.0)
        );
        // Absent family must return Ok(None), never silent Ok(Some(0.0)).
        assert_eq!(
            parse_metric_counter_sum(body, "picket_missing_total").unwrap(),
            None
        );
        assert_eq!(
            parse_metric_counter_sum("", "picket_queries_total").unwrap(),
            None
        );

        // Malformed, missing, non-finite, or negative values must fail.
        for bad in [
            "picket_queries_total NaN\n",
            "picket_queries_total +Inf\n",
            "picket_queries_total -Inf\n",
            "picket_queries_total -1\n",
            "picket_queries_total{edge=\"a\"} not_a_number\n",
            "picket_queries_total{edge=\"a\"}\n",
        ] {
            assert!(
                parse_metric_counter_sum(bad, "picket_queries_total").is_err(),
                "expected error for {bad:?}"
            );
        }
    }
}
