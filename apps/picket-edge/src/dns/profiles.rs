//! The device a query comes from, what limits, temporary allows and the log key it by, and the
//! outcome of profile choice ([`super::assigned`] makes it).

use std::net::IpAddr;
use std::sync::Arc;

use crate::neighbours::{Mac, format_mac, parse_mac};

/// The device a query comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// The source address (IPv4-mapped IPv6 as IPv4).
    pub ip: IpAddr,
    /// Its MAC, verified on its link.
    pub mac: Option<Mac>,
}

impl Device {
    /// The log's `device`: the MAC, else none.
    pub fn log_name(&self) -> Option<String> {
        self.mac.as_ref().map(format_mac)
    }
}

/// What rate limits, temporary allows and the recent-blocks ring key a device by: its verified
/// MAC, else its address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DeviceKey {
    Mac(Mac),
    Addr(IpAddr),
}

impl DeviceKey {
    /// The form `allows.json` stores (`StoredAllow::device`): the MAC or the address.
    pub fn text(&self) -> String {
        match self {
            Self::Mac(m) => format_mac(m),
            Self::Addr(ip) => ip.to_string(),
        }
    }

    /// The key a stored device text names ([`Self::text`]); `None` for anything else.
    pub fn parse(text: &str) -> Option<Self> {
        parse_mac(text).map(Self::Mac).or_else(|| {
            text.parse::<IpAddr>()
                .ok()
                .map(|ip| Self::Addr(ip.to_canonical()))
        })
    }

    /// Calls `f` with [`Self::text`] written into a stack buffer: no allocation on the query
    /// path.
    pub fn with_text<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        use std::fmt::Write as _;
        match self {
            Self::Mac(m) => {
                let mut b = StackText::default();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write to String is infallible"
                )]
                let _ = write!(
                    b,
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    m[0], m[1], m[2], m[3], m[4], m[5]
                );
                f(b.as_str())
            }
            Self::Addr(ip) => {
                let mut b = StackText::default();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write to String is infallible"
                )]
                let _ = write!(b, "{ip}");
                f(b.as_str())
            }
        }
    }
}

/// A short text written on the stack (an address or a MAC: at most 45 bytes).
struct StackText {
    buf: [u8; 64],
    len: usize,
}

impl Default for StackText {
    fn default() -> Self {
        Self { buf: [0; 64], len: 0 }
    }
}

impl StackText {
    fn as_str(&self) -> &str {
        // Only `write_str` fills the buffer, with whole `str`s.
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl std::fmt::Write for StackText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(std::fmt::Error)?;
        self.buf
            .get_mut(self.len..end)
            .ok_or(std::fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The result of profile choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The profile id.
    Profile(Arc<str>),
    /// The assignment gives the client no profile (REFUSED, EDE 18).
    Refused,
    /// The profile named in the DoH path or DoT name isn't one the client may use
    /// (DoH 403; DoT REFUSED, EDE 18).
    NamedRefused,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_text_on_the_stack_equals_text() {
        for k in [
            DeviceKey::Mac([0xaa, 0x0b, 0, 0xff, 1, 2]),
            DeviceKey::Addr("192.168.1.140".parse().unwrap()),
            DeviceKey::Addr("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255".parse().unwrap()),
            DeviceKey::Addr("2001:db8::1".parse().unwrap()),
        ] {
            assert_eq!(k.with_text(str::to_owned), k.text());
            assert_eq!(DeviceKey::parse(&k.text()).map(|p| p.text()), Some(k.text()));
        }
        assert_eq!(DeviceKey::parse("Kids tablet"), None);
    }
}
