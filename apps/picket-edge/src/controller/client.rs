//! The edge's client for its controller: [`picket_unifi::Client`] as the controller
//! config sets it up, its errors as Core takes them ([`ControllerError`]).
//!
//! Trust is what the config says, never less: the leaf certificate's SHA-256 (`pin_sha256`, for a
//! self-signed console certificate), or a private trust store, alone or beside the Mozilla roots,
//! or the Mozilla roots alone. HTTPS only.

use http::Method;
use picket_api::unifi::{ControllerConfig, ControllerError};
use picket_unifi::Trust;
pub use picket_unifi::client::{MAX_SMALL, Reply, endpoint};
use serde::de::DeserializeOwned;

/// Error codes ([`ControllerError::code`]): the client's, and the edge's own.
pub mod code {
    pub use picket_unifi::code::*;

    /// Two lists of one read disagree (a change landed between them): read again.
    pub const INCONSISTENT: &str = "inconsistent";
    /// The controller lacks what the write needs (client groups, device tags).
    pub const UNSUPPORTED: &str = "unsupported";
    /// Core's grant names another controller generation, or it no longer asks for the write.
    pub const NOT_GRANTED: &str = "not_granted";
    pub const MISMATCH: &str = "mismatch";
    /// The controller has a record of a client the write needed it to have none of.
    pub const CLIENT_KNOWN: &str = "client_known";
    /// A write that may or may not have reached the controller before the edge stopped.
    pub const INTERRUPTED: &str = "interrupted";
    /// Core didn't answer to confirm its grant right before a write: nothing was sent.
    pub const UNCONFIRMED: &str = "unconfirmed";
}

/// The shared client's error as Core takes it.
pub fn error(e: picket_unifi::Error) -> ControllerError {
    ControllerError::new(e.code, e.detail)
}

/// 64 lowercase hex digits as bytes.
pub(crate) fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if !picket_api::ids::is_object_id(s) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The trust the controller config asks for.
fn trust(cfg: &ControllerConfig) -> Result<Trust, ControllerError> {
    let invalid = |m: String| ControllerError::new(code::INVALID, m);
    let Some(pin) = cfg.pin_sha256.as_deref() else {
        return crate::dns::upstream::tls::roots(cfg.trust_store.as_deref(), cfg.mozilla_roots)
            .map(Trust::Roots)
            .map_err(|e| invalid(format!("controller trust store: {}", crate::diag::cap_chain(&e))));
    };
    if cfg.trust_store.is_some() || cfg.mozilla_roots {
        return Err(invalid(
            "controller trust: a pin goes without a trust store or the Mozilla roots".into(),
        ));
    }
    parse_hex32(pin)
        .map(Trust::Pin)
        .ok_or_else(|| invalid("controller pin_sha256: not 64 lowercase hex digits".into()))
}

/// A client for one controller, used by one task at a time (the controller worker).
#[derive(Debug)]
pub struct ControllerClient(picket_unifi::Client);

impl ControllerClient {
    pub fn new(cfg: &ControllerConfig, api_key: &str) -> Result<Self, ControllerError> {
        Self::with_trust(&cfg.url, api_key, trust(cfg)?)
    }

    pub fn with_trust(url: &str, api_key: &str, trust: Trust) -> Result<Self, ControllerError> {
        let agent = format!("picket-edge/{}", picket_api::release_version());
        picket_unifi::Client::new(url, api_key, trust, &agent)
            .map(Self)
            .map_err(error)
    }

    /// The parsed controller origin (`scheme`, `host`, `port`).
    pub fn origin(&self) -> &picket_unifi::client::Origin {
        self.0.origin()
    }

    /// [`picket_unifi::Client::separate`].
    pub fn separate(&self) -> Self {
        Self(self.0.separate())
    }

    /// [`picket_unifi::Client::get_if_changed`].
    pub async fn get_if_changed(
        &self,
        path: &str,
        etag: Option<&str>,
        max: u64,
    ) -> Result<Reply, ControllerError> {
        self.0.get_if_changed(path, etag, max).await.map_err(error)
    }

    /// [`picket_unifi::Client::call`].
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        max: u64,
    ) -> Result<Reply, ControllerError> {
        self.0.call(method, path, body, max).await.map_err(error)
    }

    /// [`Self::call`] while `still` allows it, asked last right before the request goes out
    /// ([`picket_unifi::Client::call_if`]).
    pub async fn call_while(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        max: u64,
        still: &(dyn Fn() -> Result<(), ControllerError> + Sync),
    ) -> Result<Reply, ControllerError> {
        let refusal = std::sync::OnceLock::new();
        let go = || match still() {
            Ok(()) => true,
            Err(e) => refusal.set(e).is_err(),
        };
        let sent = self
            .0
            .call_if(method, path, body, max, &go)
            .await
            .map_err(error)?;
        sent.ok_or_else(|| {
            refusal
                .into_inner()
                .unwrap_or_else(|| ControllerError::new(code::INVALID, "the request wasn't sent"))
        })
    }

    /// GET `path` and decode a 200 reply as `T`, at most `max` bytes.
    pub async fn get<T: DeserializeOwned>(&self, path: &str, max: u64) -> Result<T, ControllerError> {
        self.0.get(path, max).await.map_err(error)
    }
}

/// [`picket_unifi::client::decode`].
pub fn decode<T: DeserializeOwned>(path: &str, r: &Reply) -> Result<T, ControllerError> {
    picket_unifi::client::decode(path, r).map_err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_and_stores_are_exclusive() {
        let mut cfg = ControllerConfig {
            url: "https://unifi.lan".into(),
            pin_sha256: Some("ab".repeat(32)),
            ..Default::default()
        };
        let refused = |cfg: &ControllerConfig| ControllerClient::new(cfg, "k").unwrap_err().code;
        assert!(ControllerClient::new(&cfg, "k").is_ok());
        cfg.mozilla_roots = true;
        assert_eq!(refused(&cfg), code::INVALID);
        cfg.mozilla_roots = false;
        cfg.pin_sha256 = Some("AB".repeat(32));
        assert_eq!(refused(&cfg), code::INVALID);
        cfg.pin_sha256 = None;
        cfg.trust_store = Some("not a certificate".into());
        assert_eq!(refused(&cfg), code::INVALID);
        // HTTPS only, even to this host.
        cfg.trust_store = None;
        cfg.url = "http://127.0.0.1".into();
        assert_eq!(refused(&cfg), code::INVALID);
    }
}
