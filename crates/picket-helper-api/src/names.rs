//! What the reader of connection names on the gateway tells the edge
//! (`docs/decisions/0330-names-seen-by-a-sensor.md`): `picket-edge-helper read-names` connects to
//! the edge's socket and writes one [`Report`] a line, as JSON. The edge writes nothing: it lets go
//! of the connection when it wants no more names, and the reader ends.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// The edge's socket. `picket-edge-names.path` starts the reader while it is there.
pub const DEFAULT_SOCKET: &str = "/run/picket/names.sock";
/// The NFLOG group the first packets of each connection are copied to. UniFi uses 0 to 4.
pub const NFLOG_GROUP: u16 = 880;
/// Longest line. A name in a report has at most 253 bytes.
pub const MAX_LINE: usize = 1024;

/// A request to the firewall helper (`helper::kind::COPY_PACKETS`): copy the first packets of new
/// connections to [`NFLOG_GROUP`], for as long as this connection to the helper lasts. Asked again,
/// it tells how the rule is now.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleResponse {
    /// The rule is there, for IPv4 and IPv6.
    pub in_place: bool,
    /// Why it isn't: [`ACCOUNTING_OFF`], [`DISABLED`], or the failure as a text, which may pass.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The kernel doesn't count the packets of connections, which the rule needs. UniFi's traffic
/// identification switches it on.
pub const ACCOUNTING_OFF: &str = "accounting_off";
/// The firewall helper was disabled by hand.
pub const DISABLED: &str = "helper_disabled";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Report {
    Name(Connection),
    /// The counters since the reader started. They come every few seconds, whatever the traffic,
    /// but not while Suricata hangs.
    Alive(Counters),
}

/// One connection and the name it carried.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub client: IpAddr,
    pub server: IpAddr,
    /// The server's port.
    pub port: u16,
    pub kind: Kind,
    pub name: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// Packets read. It is brought up to date only when another packet comes.
    pub packets: u64,
    /// How often the kernel had no room for more packets.
    pub lost: u64,
}

/// Where the name was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The SNI of a TLS handshake over TCP.
    Tls,
    /// The Host of an HTTP request without TLS.
    Http,
    /// The SNI of a QUIC handshake.
    Quic,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Tls => "tls",
            Kind::Http => "http",
            Kind::Quic => "quic",
        }
    }
}
