//! What a download module sends through its check's HTTP client ([`Ctx::http`]) and gets back,
//! and the helpers modules share for conditional requests.
//!
//! The client is the host's: HTTPS only, redirects followed by the client unless the request says
//! otherwise (at most five, each to an `https://` URL), credential headers ([`Req::credential`])
//! sent only with the first request, never across a redirect, a request's body never sent to
//! another origin (a redirect that would do so fails the request), deadlines on every exchange, and
//! the provider's proxy applied without the module seeing it. Bodies are decoded as they stream and
//! bounded by the reader: [`Ctx::bytes_limited`] for small API answers, [`Ctx::stage`] for
//! downloads.
//!
//! With [`OnRedirect::Return`] ([`Req::on_redirect`]) a request is sent once, and a redirect comes
//! back like any other response, its `Location` neither checked nor followed. The rest stays as
//! above. The module then does what the client does otherwise:
//!
//! - Before it sends another request, it joins `Location` to [`Resp::url`] and checks the result
//!   with [`check_url`]. The header may be missing or unreadable, or lead away from HTTPS.
//! - It sends credentials or a body there only if the origin is one they are meant for.
//! - It limits how many redirects it follows.
//! - It keeps `Location` out of logs, error texts and stored state: the URL may hold a token.
//!
//! [`Ctx::bytes_limited`]: super::Ctx::bytes_limited
//! [`Ctx::http`]: super::Ctx::http
//! [`Ctx::stage`]: super::Ctx::stage

use std::pin::Pin;

use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use jiff::Timestamp;
use url::Url;

use super::{CheckError, OverDownloadLimit, StageWriter, dates};

/// An HTTP failure, without any URL or secret in its text.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("{0}")]
    Transport(String),
    #[error("timed out {0}")]
    Timeout(&'static str),
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    RouteUnavailable(String),
    #[error("provider route changed")]
    RouteChanged,
    /// A body over the size its reader allows ([`Resp::bytes_limited`]).
    #[error("the body is larger than {0} bytes")]
    TooLarge(u64),
    /// A staged file over the download limit.
    #[error(transparent)]
    OverDownloadLimit(#[from] OverDownloadLimit),
    /// The host's own file for a body: what it was doing, and why it couldn't.
    #[error("cannot {0} the staged file: {1}")]
    Staging(&'static str, #[source] std::io::Error),
    #[error("cancelled")]
    Cancelled,
}

/// The download HTTP client a check gets ([`super::Ctx::http`]); the host implements it.
#[async_trait::async_trait]
pub trait HttpClient: Send + Sync {
    /// Sends `req`, following redirects as the module docs say unless [`Req::on_redirect`] turns
    /// that off, and returns once the final response's head arrived.
    async fn send(&self, req: Req) -> Result<Resp, HttpError>;
}

/// One request header. Its `Debug` leaves the value out (it may hold a secret).
#[derive(Clone)]
pub struct Header {
    pub name: HeaderName,
    pub value: HeaderValue,
    /// Sent only with the first request, never after a redirect.
    pub credential: bool,
}

impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

/// What the client does with a redirect that answers a request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnRedirect {
    /// Follows it, within the limits in the module docs.
    #[default]
    Follow,
    /// Returns it as the response, as the server sent it, without another request. The module
    /// checks its `Location` itself (the module docs).
    Return,
}

/// A request. Its `Debug` leaves out the URL's query and user info, header values and the body,
/// and redacts every resolved secret value from the rest (README §2 Secrets).
#[derive(Clone)]
pub struct Req {
    pub method: Method,
    pub url: Url,
    pub headers: Vec<Header>,
    pub body: Option<Bytes>,
    pub on_redirect: OnRedirect,
}

impl std::fmt::Debug for Req {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::secrets::debug_redacted(f, |f| {
            f.debug_struct("Req")
                .field("method", &self.method)
                .field("url", &crate::url_for_logs(&self.url))
                .field(
                    "headers",
                    &self.headers.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(),
                )
                .finish_non_exhaustive()
        })
    }
}

impl Req {
    pub fn get(url: Url) -> Self {
        Self {
            method: Method::GET,
            url,
            headers: vec![],
            body: None,
            on_redirect: OnRedirect::default(),
        }
    }

    pub fn post(url: Url, body: Bytes) -> Self {
        Self {
            method: Method::POST,
            url,
            headers: vec![],
            body: Some(body),
            on_redirect: OnRedirect::default(),
        }
    }

    /// Sets what the client does with a redirect; without it, the client follows.
    pub fn on_redirect(mut self, on_redirect: OnRedirect) -> Self {
        self.on_redirect = on_redirect;
        self
    }

    /// Adds a header; values that aren't valid header text are refused.
    pub fn header(mut self, name: &str, value: &str) -> Result<Self, HttpError> {
        self.headers.push(make_header(name, value, false)?);
        Ok(self)
    }

    /// Adds a credential header (never sent across a redirect).
    pub fn credential(mut self, name: &str, value: &str) -> Result<Self, HttpError> {
        let mut h = make_header(name, value, true)?;
        h.value.set_sensitive(true);
        self.headers.push(h);
        Ok(self)
    }
}

fn make_header(name: &str, value: &str, credential: bool) -> Result<Header, HttpError> {
    let n = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| HttpError::Refused(format!("{name:?} is not a header name")))?;
    // The value is never quoted: it may hold a secret.
    let v = HeaderValue::from_str(value)
        .map_err(|_| HttpError::Refused(format!("the value of header {n} is not valid header text")))?;
    Ok(Header {
        name: n,
        value: v,
        credential,
    })
}

/// A response body: decoded chunks, each within the client's deadlines. The host's client fails
/// a chunk that takes longer than its idle timeout and a body that takes longer than its body
/// deadline (five minutes) from the first read; the testkit's client has the idle timeout only.
pub type Body = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;

/// A response whose head has arrived; the body is read with
/// [`Ctx::bytes_limited`](super::Ctx::bytes_limited) or [`Ctx::stage`](super::Ctx::stage).
pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    /// The URL that answered (after redirects).
    pub url: Url,
    /// Redirects followed.
    pub redirects: usize,
    pub body: Body,
}

impl std::fmt::Debug for Resp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resp")
            .field("status", &self.status)
            .field("redirects", &self.redirects)
            .finish_non_exhaustive()
    }
}

impl Resp {
    /// A header as text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// The media type, lowercased, without parameters.
    pub fn media_type(&self) -> Option<String> {
        self.header("content-type")
            .map(|v| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
    }

    /// True for `text/html` (captive portals, error pages): a failed check (providers.md §2).
    pub fn is_html(&self) -> bool {
        self.media_type().as_deref() == Some("text/html")
    }

    /// Reads the whole (decoded) body, at most `max` bytes. It doesn't notice a cancelled check: a
    /// check reads with [`Ctx::bytes_limited`](super::Ctx::bytes_limited).
    pub async fn bytes_limited(mut self, max: usize) -> Result<Bytes, HttpError> {
        let mut out = BytesMut::new();
        while let Some(chunk) = self.body.next().await {
            let chunk = chunk?;
            if out.len() + chunk.len() > max {
                return Err(HttpError::TooLarge(max as u64));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out.freeze())
    }

    /// Streams the decoded body into `w`, chunk by chunk; `w` enforces the size cap. Returns the
    /// bytes written.
    pub async fn stream_into(
        self,
        w: &mut StageWriter,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<u64, HttpError> {
        self.stream_checked(w, cancel, |_, _| Ok(())).await
    }

    /// [`Self::stream_into`], calling `check` with each chunk and the bytes so far before it is
    /// written; an error from `check` ends the body there.
    pub async fn stream_checked(
        mut self,
        w: &mut StageWriter,
        cancel: &tokio_util::sync::CancellationToken,
        mut check: impl FnMut(&[u8], u64) -> Result<(), HttpError>,
    ) -> Result<u64, HttpError> {
        let mut total = 0u64;
        loop {
            let next = tokio::select! {
                _ = cancel.cancelled() => return Err(HttpError::Cancelled),
                n = self.body.next() => n,
            };
            match next {
                None => break,
                Some(chunk) => {
                    let chunk = chunk?;
                    total += chunk.len() as u64;
                    check(&chunk, total)?;
                    w.write(&chunk).await?;
                }
            }
        }
        Ok(total)
    }

    /// Drops the body unread (a probe that didn't want it).
    pub fn discard(self) {}
}

/// What a response head costs, for the scheduler's cost ratio.
pub const HEAD_COST: u64 = 600;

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

/// A URL as providers are matched by it (adding a feed by URL): parsed, so the scheme and host
/// are lowercase and a default port is dropped, without a fragment; otherwise exact, the query
/// included.
pub fn url_key(u: &Url) -> String {
    let mut u = u.clone();
    u.set_fragment(None);
    u.to_string()
}

/// BLAKE3 hex digest of [`url_key`], safe to store in provider state when a URL or redirect
/// target may contain resolved secrets.
pub fn url_key_digest(u: &Url) -> String {
    blake3::hash(url_key(u).as_bytes()).to_hex().to_string()
}

/// An ETag as a version: trimmed, at most 256 bytes of visible ASCII.
pub fn etag_of(resp: &Resp) -> Option<String> {
    let v = resp.header("etag")?.trim();
    (!v.is_empty() && v.len() <= 256 && v.bytes().all(|b| (0x21..0x7f).contains(&b))).then(|| v.to_string())
}

/// `Last-Modified` as received (for `If-Modified-Since`) and as a time; none before 1970, as for a
/// list's own date ([`dates::parse_loose_date`]).
pub fn last_modified_of(resp: &Resp) -> Option<(String, Timestamp)> {
    let v = resp.header("last-modified")?.trim();
    if v.len() > 80 {
        return None;
    }
    dates::parse_http_date(v)
        .filter(|t| *t >= Timestamp::UNIX_EPOCH)
        .map(|t| (v.to_string(), t))
}

/// A failed check for an unexpected status (providers.md §2: anything but 200, 206 or 304).
pub fn bad_status(resp: &Resp) -> CheckError {
    CheckError::Failed(anyhow::anyhow!(
        "the server answered HTTP {}",
        resp.status.as_u16()
    ))
}

/// The cooldown a `429` or `503` asks for: the deadline its `Retry-After` names
/// ([`dates::retry_after`]), held to [`dates::MAX_COOLDOWN`]. `None` for any other status, or
/// without a valid `Retry-After` after `now`: the answer is then an ordinary failure.
pub fn cooldown_from(status: u16, retry_after: Option<&str>, now: Timestamp) -> Option<Timestamp> {
    if !matches!(status, 429 | 503) {
        return None;
    }
    dates::bound_cooldown(dates::retry_after(retry_after?, now)?, now)
}

/// [`cooldown_from`] of an answer.
pub fn cooldown_of(resp: &Resp, now: Timestamp) -> Option<Timestamp> {
    cooldown_from(resp.status.as_u16(), resp.header("retry-after"), now)
}

/// A pause scope ([`DownloadModule::pause_scope`](super::DownloadModule::pause_scope)) of one
/// server: `http:` and the origin of `url` (scheme, host, a port other than the default), so
/// providers on one server share a cooldown, whatever their modules, and those on others don't.
/// `http` alone for a URL that doesn't parse.
pub fn origin_scope(url: &str) -> String {
    Url::parse(url).map_or_else(
        |_| "http".to_string(),
        |u| format!("http:{}", u.origin().ascii_serialization()),
    )
}

/// Refuses a URL with user info: it would go out as Basic auth on every hop of a same-host
/// redirect (README §2 Secrets). The client checks every request with it.
pub fn refuse_user_info(url: &Url) -> Result<(), HttpError> {
    if has_user_info(url) {
        return Err(HttpError::Refused(
            "a URL with a user name or password; use a header with a secret".into(),
        ));
    }
    Ok(())
}

/// The next hop of a redirect, as the client follows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redirect {
    pub url: Url,
    pub method: Method,
    /// False when the redirect turns the request into a body-less GET (`303`, or `301`/`302`
    /// after a POST).
    pub keep_body: bool,
}

/// The client's redirect policy (the module docs), for a request that follows redirects
/// ([`OnRedirect::Follow`]): `None` when `status` isn't a redirect (`304`
/// isn't); else the next hop from `location`, joined to `url`, without user info and only to
/// `https://`. `redirects` counts those followed so far; past `max_redirects` (or any, with
/// zero) the request fails. So does one that would send `body` (the current request's) to another
/// origin than `url`'s: another scheme, host or effective port. An empty body doesn't count as one.
pub fn redirect(
    url: &Url,
    method: &Method,
    body: Option<&Bytes>,
    status: StatusCode,
    location: Option<&str>,
    redirects: usize,
    max_redirects: usize,
) -> Result<Option<Redirect>, HttpError> {
    if !status.is_redirection() || status == StatusCode::NOT_MODIFIED {
        return Ok(None);
    }
    if max_redirects == 0 {
        return Err(HttpError::Refused("redirects are not allowed".into()));
    }
    let Some(loc) = location else {
        return Err(HttpError::Refused(format!(
            "a {status} redirect without a Location"
        )));
    };
    let mut next = url
        .join(loc)
        .map_err(|_| HttpError::Refused("a redirect to an unreadable Location".into()))?;
    // No credentials across a redirect (README §2 Secrets): a Location's user info is dropped.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "clearing redirect userinfo; non-https URLs are rejected next"
    )]
    let _ = next.set_username("");
    #[expect(
        clippy::let_underscore_must_use,
        reason = "clearing redirect userinfo; non-https URLs are rejected next"
    )]
    let _ = next.set_password(None);
    if next.scheme() != "https" {
        return Err(HttpError::Refused("a redirect away from HTTPS".into()));
    }
    if redirects + 1 > max_redirects {
        return Err(HttpError::Refused(format!("more than {max_redirects} redirects")));
    }
    let to_get = status == StatusCode::SEE_OTHER
        || ((status == StatusCode::MOVED_PERMANENTLY || status == StatusCode::FOUND)
            && method == Method::POST);
    if !to_get && body.is_some_and(|b| !b.is_empty()) && next.origin() != url.origin() {
        return Err(HttpError::Refused(
            "a redirect that would send the request's body to another origin".into(),
        ));
    }
    Ok(Some(Redirect {
        url: next,
        method: if to_get { Method::GET } else { method.clone() },
        keep_body: !to_get,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_last_modified_before_1970_is_none() {
        let of = |date: &'static str| {
            last_modified_of(&Resp {
                status: StatusCode::OK,
                headers: HeaderMap::from_iter([(
                    HeaderName::from_static("last-modified"),
                    HeaderValue::from_static(date),
                )]),
                url: "https://lists.example/a".parse().unwrap(),
                redirects: 0,
                body: Box::pin(futures_util::stream::empty()),
            })
        };
        let epoch = "Thu, 01 Jan 1970 00:00:00 GMT";
        assert_eq!(of(epoch), Some((epoch.into(), Timestamp::UNIX_EPOCH)));
        for early in ["Wed, 31 Dec 1969 23:59:59 GMT", "Sat, 01 Jan 0000 00:00:00 +1400"] {
            assert!(dates::parse_http_date(early).is_some(), "{early}");
            assert_eq!(of(early), None, "{early}");
        }
    }

    /// URLs are stored and shown as they are; a password belongs in a header with a secret.
    #[test]
    fn urls_carry_no_credentials() {
        assert!(check_url("https://lists.example/a").is_ok());
        for url in [
            "https://user@lists.example/a",
            "https://:password@lists.example/a",
            "https://user:password@lists.example/a",
        ] {
            assert!(check_url(url).is_err(), "{url}");
            assert!(refuse_user_info(&url.parse().unwrap()).is_err(), "{url}");
        }
        let long = |n: usize| format!("https://lists.example/{}", "a".repeat(n - 22));
        assert!(check_url(&long(MAX_URL)).is_ok());
        assert!(check_url(&long(MAX_URL + 1)).is_err());
    }

    #[test]
    fn redirects_are_bounded_and_change_the_method_as_the_fetch_standard_does() {
        let from: Url = "https://lists.example/a".parse().unwrap();
        let go = |method: Method, status: u16, to: &str, done: usize| {
            redirect(
                &from,
                &method,
                None,
                StatusCode::from_u16(status).unwrap(),
                Some(to),
                done,
                2,
            )
        };
        let next = go(Method::GET, 302, "https://user:pw@cdn.example/b", 1)
            .unwrap()
            .unwrap();
        assert_eq!(next.url.as_str(), "https://cdn.example/b");
        assert!(go(Method::GET, 302, "/b", 2).is_err(), "the third of two allowed");
        assert!(go(Method::GET, 302, "http://lists.example/b", 0).is_err());
        assert!(matches!(go(Method::GET, 304, "/b", 0), Ok(None)));
        for (method, status, to_get) in [
            (Method::POST, 301, true),
            (Method::POST, 302, true),
            (Method::POST, 303, true),
            (Method::PUT, 303, true),
            (Method::POST, 307, false),
            (Method::POST, 308, false),
            (Method::PUT, 301, false),
            (Method::PUT, 302, false),
        ] {
            let r = go(method.clone(), status, "/b", 0).unwrap().unwrap();
            let want = if to_get { Method::GET } else { method.clone() };
            assert_eq!((r.method, r.keep_body), (want, !to_get), "{method} {status}");
        }
    }

    #[test]
    fn a_redirect_keeps_a_body_only_on_its_origin() {
        let from: Url = "https://lists.example/a".parse().unwrap();
        let go = |method: Method, body: &'static str, status: u16, to: &str| {
            let status = StatusCode::from_u16(status).unwrap();
            redirect(&from, &method, Some(&Bytes::from(body)), status, Some(to), 0, 5)
        };
        for to in ["/b", "https://LISTS.example:443/b"] {
            assert!(go(Method::POST, "login", 307, to).is_ok(), "{to}");
        }
        for to in [
            "https://cdn.example/b?key=k-1",
            "https://lists.example:8443/b?key=k-1",
        ] {
            for (method, status) in [
                (Method::POST, 307),
                (Method::POST, 308),
                (Method::PUT, 301),
                (Method::PUT, 302),
            ] {
                let e = go(method.clone(), "login", status, to).unwrap_err();
                assert_eq!(
                    e.to_string(),
                    "a redirect that would send the request's body to another origin",
                    "{method} {status} {to}"
                );
                assert!(go(method, "", status, to).is_ok(), "an empty body holds nothing");
            }
            assert!(go(Method::POST, "login", 303, to).is_ok(), "the body is dropped");
        }
    }

    #[test]
    fn cooldowns_from_429_and_503() {
        let now: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let at = |s: &str| Some(s.parse::<Timestamp>().unwrap());
        assert_eq!(cooldown_from(429, Some("120"), now), at("2026-01-01T00:02:00Z"));
        // Longer than an hour: kept whole.
        assert_eq!(
            cooldown_from(503, Some("Thu, 01 Jan 2026 03:00:00 GMT"), now),
            at("2026-01-01T03:00:00Z")
        );
        // Held to a week.
        assert_eq!(
            cooldown_from(429, Some("99999999"), now),
            at("2026-01-08T00:00:00Z")
        );
        // No valid Retry-After, a date already past, another status: an ordinary failure.
        assert_eq!(cooldown_from(429, None, now), None);
        assert_eq!(cooldown_from(429, Some("soon"), now), None);
        assert_eq!(cooldown_from(503, Some("-5"), now), None);
        assert_eq!(
            cooldown_from(503, Some("Wed, 31 Dec 2025 23:00:00 GMT"), now),
            None
        );
        assert_eq!(cooldown_from(500, Some("120"), now), None);
        assert_eq!(cooldown_from(200, Some("120"), now), None);
    }
}
