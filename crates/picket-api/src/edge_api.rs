//! The edge API served by core on port 7443 with mTLS (api.md §2).

use serde::{Deserialize, Serialize};

/// Default edge API port.
pub const DEFAULT_EDGE_PORT: u16 = 7443;
/// Default web port.
pub const DEFAULT_WEB_PORT: u16 = 8443;

pub mod paths {
    pub const SESSION: &str = "/v1/session";
    pub const LOGS: &str = "/v1/logs";
    pub const CSR: &str = "/v1/csr";
    /// The edge's read of its UniFi controller (#729): gzip JSON `unifi::Inventory`.
    pub const UNIFI_INVENTORY: &str = "/v1/unifi/inventory";
    /// The edge's timestamped topology changes (#729): gzip JSON `unifi::Topology`,
    /// sent separately from the inventory.
    pub const UNIFI_TOPOLOGY: &str = "/v1/unifi/topology";
    /// Device pictures core asked the edge for (`unifi::InventoryAck::pictures`): gzip JSON
    /// `unifi::Pictures`.
    pub const UNIFI_PICTURES: &str = "/v1/unifi/pictures";
    /// The NAT rules a stopped edge's `cleanup-unifi` proved gone: gzip JSON
    /// `unifi_nat::GoneRules`.
    pub const UNIFI_NAT_GONE: &str = "/v1/unifi/nat-gone";
    /// Prefix of the path-style S3 bucket `objects`.
    pub const OBJECTS: &str = "/objects/";
}

/// Object keys in the `objects` bucket (api.md §2).
pub mod keys {
    /// The edge's manifest (decision record 0131).
    pub fn config(fp_path: &str) -> String {
        format!("configs/{fp_path}.json")
    }
    /// One of the edge's configs, by id.
    pub fn config_version(fp_path: &str, id: &str) -> String {
        format!("configs/{fp_path}/{id}.json")
    }
    /// One of the edge's secrets envelopes, by id.
    pub fn secrets(fp_path: &str, id: &str) -> String {
        format!("secrets/{fp_path}/{id}.json")
    }
    /// One of the edge's UniFi assignments, by id (#729).
    pub fn assignment(fp_path: &str, id: &str) -> String {
        format!("assignments/{fp_path}/{id}.json")
    }
    pub fn bundle_head(bundle: &str, head_id: &str) -> String {
        format!("bundles/{bundle}/heads/{head_id}.json")
    }
    pub fn verdict_set_head(provider: &str, head_id: &str) -> String {
        format!("verdict-sets/{provider}/heads/{head_id}.json")
    }
    pub fn blob(blake3: &str) -> String {
        format!("blobs/{blake3}")
    }
    pub fn release(version: &str, arch: &str, file: &str) -> String {
        format!("releases/{version}/{arch}/{file}")
    }
    pub fn guard_release(version: &str, arch: &str, file: &str) -> String {
        format!("guard-releases/{version}/{arch}/{file}")
    }
}

/// `POST /v1/csr` body.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CsrRequest {
    pub csr_pem: String,
    /// The TLS listener's id.
    pub listener: String,
}

/// `POST /v1/csr` reply, signed by the LAN CA.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CsrResponse {
    pub cert_pem: String,
    pub chain_pem: String,
    /// RFC 3339.
    pub not_after: String,
}

/// Error body shared by the edge API and the UI API: `{"error": {"code", "message"}}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
}

impl ErrorBody {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error: ErrorDetail {
                code: code.into(),
                message: message.into(),
            },
        }
    }
}
