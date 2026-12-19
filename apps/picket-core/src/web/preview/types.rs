use std::collections::BTreeMap;
use std::net::IpAddr;

use picket_api::edge_config::{BlockResponse, FailMode, FwGranularity, ZoneFallback};
use picket_rules::matcher::Outcome;
use picket_rules::rewrite::RewriteAnswer;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::super::impact::ImpactBody;
use crate::compiler::spec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreviewOutcome {
    Answer,
    BlockResponse,
    Servfail,
    Refused,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreviewKind {
    Serving,
    Proposed,
    HistoricalBundle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreviewConfirmation {
    Confirmed,
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreviewStage {
    Query,
    Cname,
    AnswerIp,
    ProviderScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AddressFrom {
    Request,
    DeviceKey,
    LastSeen,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MacFrom {
    DeviceKey,
    /// The UniFi client or device the controller lists at the address.
    Controller,
    Unknown,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PreviewSource {
    pub address: Option<IpAddr>,
    pub address_from: AddressFrom,
    /// Time of the query that supplied the inferred address.
    pub last_seen_at: Option<String>,
    pub mac: Option<String>,
    pub mac_from: MacFrom,
}

/// What the edge's UniFi assignment gives the source.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PreviewSelection {
    /// Null when the edge refuses the source or the preview can't tell.
    pub profile: Option<String>,
    /// How the assignment gives `profile` (as a record's `selected`), why the edge refuses (as a
    /// record's `refusal`), or `unknown_source` when the source can't be placed.
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PreviewMatch {
    pub rule: String,
    pub feed: String,
    pub line: Option<i64>,
    pub role: picket_rules::matcher::Role,
    pub level: Option<picket_rules::Level>,
    pub how: picket_rules::matcher::MatchHow,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PreviewProvider {
    pub provider: String,
    pub in_scope: bool,
    pub would_consult: bool,
    pub cached_verdict_unknown: bool,
    pub called: bool,
    pub fail_mode: FailMode,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum PreviewResponse {
    Admission {
        rcode: String,
    },
    UnknownAdmission,
    /// One of the edge's own names (`edge_dns.name` and its `*.name`): answered with the edge's
    /// address on the client's network.
    EdgeName,
    Local {
        rcode: String,
        addresses: Vec<IpAddr>,
    },
    MinimalAny {
        rcode: String,
    },
    SampleOrUpstream {
        upstream_group: String,
    },
    Block {
        #[serde(flatten)]
        response: BlockResponse,
    },
    HostMapping {
        host_mapping: Vec<(IpAddr, u32)>,
        ttl: u32,
    },
    Rewrite {
        #[serde(flatten)]
        answer: RewriteAnswer,
        #[serde(skip_serializing_if = "Option::is_none")]
        target: Option<Box<PreviewResponse>>,
    },
    ForwardZone {
        zone: String,
        group: String,
        fallback: ZoneFallback,
    },
    InvalidSample {
        invalid_sample: String,
    },
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreviewPolicyName {
    #[default]
    Serving,
    Proposed,
}

/// A historical bundle head replaces that bundle in the serving configuration. The profile and
/// the UniFi assignment stay the serving ones.
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(
    untagged,
    deny_unknown_fields,
    expecting = "serving, proposed, or an object containing only a hexadecimal head"
)]
pub enum PreviewPolicy {
    Named(PreviewPolicyName),
    Head { head: String },
}

impl Default for PreviewPolicy {
    fn default() -> Self {
        Self::Named(PreviewPolicyName::Serving)
    }
}

/// Answer-section records only, at age zero. Supported types: A, AAAA, CNAME. Other types are
/// refused rather than silently omitting SVCB hints or targets from response checks.
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SampleRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub data: String,
    pub ttl: u32,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewBody {
    pub edge: String,
    /// A device key (MAC or address).
    pub device: String,
    /// Explicit source address; overrides an address supplied as the device key.
    pub address: Option<String>,
    /// The profile DNS name a DoH path or DoT name asks for; the source must be allowed the profile it names.
    pub profile: Option<String>,
    pub name: String,
    /// DNS record type. OPT and meta types 128–254 are rejected; the edge answers NOTIMP for them.
    #[serde(default = "default_qtype")]
    pub qtype: String,
    #[serde(default)]
    pub policy: PreviewPolicy,
    /// Overrides policy for the before side of a comparison.
    pub before: Option<PreviewPolicy>,
    pub after: Option<PreviewPolicy>,
    pub proposed_change: Option<ImpactBody>,
    pub sample_answer: Option<Vec<SampleRecord>>,
}

fn default_qtype() -> String {
    "A".into()
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PolicyLabel {
    pub kind: PreviewKind,
    pub configuration: Option<String>,
    /// The UniFi assignment (its id) the profile was chosen under; null when the edge has none.
    pub assignment: Option<String>,
    /// Changed proposed definitions have no compiled head: these are the pinned feed inputs.
    pub proposed_feed_runs: BTreeMap<String, spec::Runs>,
    pub serving_configuration: String,
    pub applied_configuration: Option<String>,
    pub serving_heads: BTreeMap<String, String>,
    /// Last reported heads; parts on several versions remain structured.
    pub applied_heads: BTreeMap<String, picket_api::logs::BundleVersion>,
    pub evaluated_heads: BTreeMap<String, String>,
    /// confirmed only for serving policy while online with the exact config, assignment and plain heads.
    pub confirmation: PreviewConfirmation,
    pub online: bool,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct MatcherStage {
    pub stage: PreviewStage,
    pub value: String,
    pub qtype: String,
    pub bundle: String,
    pub outcome: Outcome,
    /// Matching rules, including exceptions, cancelled rewrites and $badfilter roles.
    pub matches: Vec<PreviewMatch>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct GrantPreview {
    /// An address served in an A/AAAA record or a validated HTTPS/SVCB rewrite hint.
    pub address: IpAddr,
    pub client_ttl: u32,
    pub timeout_s: u32,
    pub granularity: FwGranularity,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PreviewResult {
    pub policy: PolicyLabel,
    pub selection: PreviewSelection,
    /// answer, block_response, servfail, refused or unknown.
    pub outcome: PreviewOutcome,
    pub response: PreviewResponse,
    pub winning_rule: Option<MatcherStage>,
    pub stages: Vec<MatcherStage>,
    pub providers: Vec<PreviewProvider>,
    /// null without a sample or when runtime state could change whether it is returned.
    pub sample_returned: Option<bool>,
    pub host_mapping_rewrites: bool,
    /// Conditional requests, never installed grants. Runtime exemptions/entries are unknown.
    pub grants: Vec<GrantPreview>,
    pub unknowns: Vec<String>,
    /// Display-only limits and other notes that do not make a decision uncertain.
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Preview {
    pub source: PreviewSource,
    pub name: String,
    pub qtype: String,
    pub before: PreviewResult,
    pub after: Option<PreviewResult>,
}
