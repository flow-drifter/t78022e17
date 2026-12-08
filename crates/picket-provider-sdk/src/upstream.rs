//! DNS server addressing shared by Picket's configuration and the lookup `dns` module: the
//! transport a server speaks, the DoH path rule, and the unspecified-address check.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    #[default]
    Dot,
    Doh,
    Udp,
    Tcp,
}

impl UpstreamProtocol {
    /// DoT and DoH are encrypted; UDP and TCP are plain.
    pub fn is_encrypted(self) -> bool {
        matches!(self, Self::Dot | Self::Doh)
    }
}

/// The longest DoH request path.
pub const MAX_DOH_PATH: usize = 256;

/// What [`is_doh_path`] accepts, for error messages.
pub const DOH_PATH_RULE: &str = "an absolute path of at most 256 bytes in RFC 3986 path characters \
     (letters, digits, -._~, %XX, !$&'()*+,;=, :, @ and /), without . or .. segments, query or fragment";

/// True for a DoH request path that core and the edge send alike (edge.md §6 upstreams,
/// providers.md §5 lookup `dns` servers): it starts with `/`, has at most [`MAX_DOH_PATH`]
/// bytes, only RFC 3986 path characters (unreserved, `%XX`, sub-delims, `:`, `@`, `/`) and no
/// `.` or `..` segment, percent-encoded or not. So no `\`, `?` or `#`, and the `url` crate
/// (core's client) and `http::Uri` (the edge's) read it the same way, unchanged.
pub fn is_doh_path(p: &str) -> bool {
    let b = p.as_bytes();
    if b.first() != Some(&b'/') || b.len() > MAX_DOH_PATH {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if !(b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                    && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
                {
                    return false;
                }
                i += 3;
            }
            c if c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&c) => i += 1,
            _ => return false,
        }
    }
    // The URL standard also reads `%2e` as a dot in a dot segment.
    p.split('/').all(|seg| {
        let seg = seg.to_ascii_lowercase().replace("%2e", ".");
        seg != "." && seg != ".."
    })
}

/// True when `ip` is unspecified (`0.0.0.0`, `::`, or IPv4-mapped `::ffff:0.0.0.0`).
///
/// Canonicalises IPv4-mapped IPv6 addresses first so `::ffff:0.0.0.0` is never mistaken for a
/// specific address (see `clippy.toml` `disallowed-methods`).
pub fn is_unspecified(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => v6.is_unspecified(),
    }
}
