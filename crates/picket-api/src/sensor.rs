//! What a network sensor sends an edge: the names it saw clients connect to
//! (`docs/decisions/0330-names-seen-by-a-sensor.md`). The format is Picket's own, so any tool that
//! reads names off the network can feed it.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::time::Timestamp;

pub use picket_helper_api::names::Kind;

/// The path on an edge's DoH listeners. A `POST` carries a JSON array of [`Observation`]s and the
/// sensor's token as a bearer token.
pub const PATH: &str = "/v1/sensor/names";
/// Most observations in one request.
pub const MAX_BATCH: usize = 256;
/// Largest request body.
pub const MAX_BODY: usize = 128 << 10;

/// One connection and the name it carried.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// When the sensor saw it (RFC 3339).
    #[serde(with = "crate::time::micros")]
    pub time: Timestamp,
    pub client: IpAddr,
    pub server: IpAddr,
    /// The server's port.
    pub port: u16,
    pub kind: Kind,
    pub name: String,
    /// Who saw it. A sensor doesn't say.
    #[serde(skip)]
    pub source: Source,
}

/// Who saw a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Source {
    /// A sensor on the network, with its token.
    #[default]
    Sensor,
    /// The reader on the gateway ([`picket_helper_api::names`]).
    Gateway,
}

impl Source {
    /// As a `blocked_name_reached` event names it.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Sensor => "sensor",
            Source::Gateway => "gateway",
        }
    }
}
