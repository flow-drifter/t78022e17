//! What a download and a lookup have in common on the wire: a [`Request`] with its [`Header`]s, a
//! response's [`Head`], whose body stands beside it, and why no response came back ([`HttpError`]). They
//! are plain data with owned texts.
//!
//! What only one of the two needs is in its own half: `download::http` adds what the client does with a
//! redirect and a body that streams, [`crate::lookup`] a deadline and a whole, bounded body. Each has
//! its own `HttpClient`.

use std::borrow::Cow;
use std::fmt;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use serde::{Deserialize, Serialize};
use url::Url;

/// The request headers whose value a provider's config may hold in clear. Any other holds only
/// `${secret:name}` references and goes out as a credential ([`Header::credential`]).
pub const LITERAL_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "cache-control",
    "content-type",
    "pragma",
    "user-agent",
];

/// Why no response, or no whole one, came back. The texts hold no URL and no header's value; the host
/// also removes every resolved secret from a text before it shows it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum HttpError {
    /// What the client waited for, as in "timed out reading the body".
    #[error("timed out {0}")]
    Timeout(Cow<'static, str>),
    /// No connection to the server or the proxy came about, its TLS handshake included.
    #[error("connect failed: {0}")]
    Connect(String),
    #[error("{0}")]
    Transport(String),
    /// The client didn't send the request (a scheme or address it doesn't allow), or refused what
    /// came back.
    #[error("{0}")]
    Refused(String),
    /// This sender confirmed no usable route exists to the destination or proxy next hop.
    #[error("{0}")]
    RouteUnavailable(String),
    /// A body over the size its reader allows.
    #[error("the body is larger than {0} bytes")]
    TooLarge(u64),
}

/// One request header. Its `Debug` leaves the value out (it may hold a secret).
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    pub name: HeaderName,
    pub value: HeaderValue,
    /// Goes to the server the request names and never across a redirect.
    pub credential: bool,
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

impl Header {
    /// A header, a credential unless it is one of [`LITERAL_HEADERS`].
    pub fn new(name: HeaderName, mut value: HeaderValue) -> Self {
        let credential = !LITERAL_HEADERS.contains(&name.as_str());
        value.set_sensitive(credential);
        Self {
            name,
            value,
            credential,
        }
    }

    fn parse(name: &str, value: &str, credential: bool) -> Result<Self, HttpError> {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| HttpError::Refused(format!("{name:?} is not a header name")))?;
        // The value is never quoted: it may hold a secret.
        let mut value = HeaderValue::from_str(value).map_err(|_| {
            HttpError::Refused(format!("the value of header {name} is not valid header text"))
        })?;
        value.set_sensitive(credential);
        Ok(Self {
            name,
            value,
            credential,
        })
    }
}

/// A request. Its `Debug` leaves out the URL's query and user info, header values and the body,
/// and redacts every resolved secret value from the rest.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    pub url: Url,
    pub headers: Vec<Header>,
    pub body: Option<Bytes>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::secrets::debug_redacted(f, |f| {
            f.debug_struct("Request")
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

impl Request {
    pub fn new(method: Method, url: Url) -> Self {
        Self {
            method,
            url,
            headers: vec![],
            body: None,
        }
    }

    /// Adds a header; values that aren't valid header text are refused.
    pub fn header(mut self, name: &str, value: &str) -> Result<Self, HttpError> {
        self.headers.push(Header::parse(name, value, false)?);
        Ok(self)
    }

    /// Adds a credential header (never sent across a redirect).
    pub fn credential(mut self, name: &str, value: &str) -> Result<Self, HttpError> {
        self.headers.push(Header::parse(name, value, true)?);
        Ok(self)
    }

    /// The value of the first header `name`.
    pub fn header_value(&self, name: &HeaderName) -> Option<&HeaderValue> {
        self.headers.iter().find(|h| h.name == *name).map(|h| &h.value)
    }
}

/// A response's head. Its `Debug` leaves the headers' values out (a cookie is a credential).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Head {
    pub status: StatusCode,
    pub headers: HeaderMap,
}

impl fmt::Debug for Head {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Head")
            .field("status", &self.status)
            .field("headers", &crate::header_names(&self.headers))
            .finish()
    }
}

impl Head {
    /// A header as text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// The media type, lowercased, without parameters.
    pub fn media_type(&self) -> Option<String> {
        self.header("content-type")
            .map(|v| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
    }

    /// True for `text/html` (captive portals, error pages).
    pub fn is_html(&self) -> bool {
        self.media_type().as_deref() == Some("text/html")
    }

    /// True when the body has a content coding that the client didn't undo: a client drops
    /// `Content-Encoding` where it decodes.
    pub fn is_encoded(&self) -> bool {
        is_encoded(&self.headers)
    }
}

/// [`Head::is_encoded`] of an answer's headers.
pub fn is_encoded(headers: &HeaderMap) -> bool {
    // Every field, each of which may list several codings.
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|coding| !coding.as_bytes().trim_ascii().eq_ignore_ascii_case(b"identity"))
}

#[cfg(all(test, feature = "download"))]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::*;
    use crate::download::http::Req;
    use crate::lookup::{HttpRequest, HttpResponse};

    /// `request` as each kind sends it, and as `Debug` writes it.
    fn shown(request: &Request) -> Vec<String> {
        let lookup = HttpRequest {
            request: request.clone(),
            timeout: Duration::from_secs(1),
            max_body: 10,
        };
        let download = Req::from(request.clone());
        vec![
            format!("{lookup:?}"),
            format!("{lookup:#?}"),
            format!("{download:?}"),
            format!("{download:#?}"),
        ]
    }

    /// `{:?}` of a download's and a lookup's request, of a header and of an answer, and the text of a
    /// refused header, hold no credential.
    #[test]
    fn no_text_of_either_kind_holds_a_credential() {
        let url = Url::parse("https://u:SECRET1@api.example/v1/domain/x?key=SECRET2").unwrap();
        let mut request = Request::new(Method::POST, url)
            .credential("x-api-key", "SECRET3")
            .unwrap()
            .header("accept", "SECRET4")
            .unwrap();
        request.body = Some(Bytes::from_static(b"SECRET5"));
        let answer = HttpResponse {
            head: Head {
                status: StatusCode::OK,
                headers: HeaderMap::from_iter([(header::SET_COOKIE, HeaderValue::from_static("SECRET6"))]),
            },
            body: Bytes::from_static(b"SECRET7"),
        };
        let refused = |r: Result<Request, HttpError>| {
            let e = r.unwrap_err();
            format!("{e} {e:?} {:?}", crate::download::HttpError::from(e.clone()))
        };
        let mut texts = shown(&request);
        assert!(
            texts
                .iter()
                .all(|t| t.contains("https://api.example/v1/domain/x") && t.contains("x-api-key")),
            "{texts:?}"
        );
        texts.push(format!("{:?} {answer:?}", request.headers));
        texts.push(refused(request.clone().credential("x-key", "SECRET8\n")));
        texts.push(refused(request.header("accept", "SECRET9\n")));
        for text in texts {
            assert!(!text.contains("SECRET"), "{text}");
        }
    }

    /// A resolved secret in a URL's host or path (a host label, a path segment) is redacted from
    /// `{:?}` too, as are header and query values.
    #[test]
    fn debug_redacts_secrets_in_host_and_path() {
        let secrets: BTreeMap<String, String> = [
            ("dqs", "dqskeyhost4711"),
            ("ipqs", "ipqspathkey0815"),
            ("hdr", "headervalue9999"),
            ("q", "queryvalue12345"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let cfg = serde_json::json!({
            "url": "https://${secret:dqs}.zen.example/url/${secret:ipqs}/x?key=${secret:q}",
            "headers": {"x-key": "${secret:hdr}"},
        });
        let r = crate::secrets::resolve(&cfg, &secrets).unwrap();
        let text = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
        let request = Request::new(Method::GET, Url::parse(&text(&r.config["url"])).unwrap())
            .credential("x-key", &text(&r.config["headers"]["x-key"]))
            .unwrap();
        for text in shown(&request) {
            for v in secrets.values() {
                assert!(!text.contains(v.as_str()), "{v} in {text}");
            }
            assert!(
                text.contains("${secret:dqs}.zen.example/url/${secret:ipqs}/x"),
                "{text}"
            );
        }
    }
}
