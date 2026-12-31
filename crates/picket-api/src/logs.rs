//! Log records (api.md §5): gzip JSON lines posted to `POST /v1/logs`, at most 1,000 per batch.
//! Every record has `t`, `ts` (RFC 3339, µs), `boot` and `seq`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::time::Timestamp;

/// Most records in one batch.
pub const MAX_BATCH_RECORDS: usize = 1000;
/// Largest JSON line accepted by core on the log endpoint.
pub const MAX_INGEST_LINE: usize = 256 << 10;
/// Largest decoded `answer.wire` (larger answers aren't sent; records set `truncated`).
pub const MAX_ANSWER_WIRE: usize = 4096;
/// Largest decoded `q.response`.
pub const MAX_RESPONSE_WIRE: usize = 2048;
/// Most preview IPs (`answers`) and target names (`targets`).
pub const MAX_PREVIEW: usize = 4;
/// Longest text core reads from one field of an `event` record, in bytes.
pub const MAX_EVENT_TEXT: usize = 1100;

/// One log record. Unknown kinds deserialize as `Unknown` and are dropped by core.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum LogRecord {
    #[serde(rename = "q")]
    Query(Box<QueryRecord>),
    #[serde(rename = "answer")]
    Answer(AnswerRecord),
    #[serde(rename = "delivery")]
    Delivery(DeliveryRecord),
    #[serde(rename = "allow")]
    Allow(AllowRecord),
    #[serde(rename = "lookup")]
    Lookup(LookupRecord),
    #[serde(rename = "condition")]
    Condition(ConditionRecord),
    #[serde(rename = "event")]
    Event(EventRecord),
    #[serde(rename = "check")]
    Check(CheckRecord),
    /// A query record the profile's `query_log` doesn't keep, sent only for core's transition
    /// replay because an activation attempt's snapshot served the query (decision record 0043).
    /// Its fields are a `q` record's. A kind of its own, so a core from before it drops it as
    /// unknown rather than keeping it in its query log.
    #[serde(rename = "transition")]
    Transition(Box<QueryRecord>),
    #[serde(other)]
    Unknown,
}

impl LogRecord {
    /// The record's header, or `None` for an unknown kind.
    pub fn header(&self) -> Option<&RecordHeader> {
        Some(match self {
            Self::Query(r) => &r.h,
            Self::Answer(r) => &r.h,
            Self::Delivery(r) => &r.h,
            Self::Allow(r) => &r.h,
            Self::Lookup(r) => &r.h,
            Self::Condition(r) => &r.h,
            Self::Event(r) => &r.h,
            Self::Check(r) => &r.h,
            Self::Transition(r) => &r.h,
            Self::Unknown => return None,
        })
    }
}

/// Fields every record carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordHeader {
    #[serde(with = "crate::time::micros")]
    pub ts: Timestamp,
    pub boot: String,
    pub seq: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    #[default]
    Udp,
    Tcp,
    Dot,
    Doh,
}

/// How the edge chose the record's profile (UI need A-4): what in the applied UniFi assignment
/// decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Selected {
    /// The network's profile: a client without a `Picket:Default:` group.
    NetworkProfile,
    /// The client's `Picket:Default:` group.
    GroupProfile,
    /// An adopted UniFi device's `Picket:Default:` tag.
    DeviceTag,
    /// A routed (or VPN) client without a device match: the one network whose subnets hold the
    /// address.
    RoutedNetwork,
    /// Named in the DoH path or DoT name, permitted by the network (its profile or an
    /// additional one).
    NamedNetwork,
    /// Named, permitted by one of the client's Picket groups.
    NamedGroup,
    /// Named, permitted by one of the device's Picket tags.
    NamedTag,
}

fn selected_token<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Selected>, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => Selected::parse(&s),
        _ => None,
    })
}

impl Selected {
    pub const ALL: [Self; 7] = [
        Self::NetworkProfile,
        Self::GroupProfile,
        Self::DeviceTag,
        Self::RoutedNetwork,
        Self::NamedNetwork,
        Self::NamedGroup,
        Self::NamedTag,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NetworkProfile => "network_profile",
            Self::GroupProfile => "group_profile",
            Self::DeviceTag => "device_tag",
            Self::RoutedNetwork => "routed_network",
            Self::NamedNetwork => "named_network",
            Self::NamedGroup => "named_group",
            Self::NamedTag => "named_tag",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// Why the edge refused to choose a profile (#729). On the `q` record of a refused
/// query; the reply is REFUSED (EDE 18), or HTTP 403 for a named DoH request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The client's network has no profile (UniFi networks start blocked).
    NetworkUnassigned,
    /// Ordinary DNS is disabled (`none` default); named DoH/DoT may still be permitted.
    DefaultNone,
    /// The client is in several `Picket:Default:` groups.
    GroupConflict,
    /// An adopted device has several `Picket:Default:` tags.
    TagConflict,
    /// An adopted device without a `Picket:Default:` tag.
    DeviceUntagged,
    /// A device the controller lists as pending adoption.
    PendingAdoption,
    /// A UniFi device whose adoption the controller doesn't report.
    AdoptionUnknown,
    /// The ingress network isn't one network of the assignment (or a routed address no one
    /// network holds).
    UnknownNetwork,
    /// The source has no verified local identity yet (no neighbour entry on the ingress link, an
    /// address on two links, a loopback source).
    UnresolvedIdentity,
    /// The assignment's lease ended.
    AssignmentExpired,
    /// No assignment, or a lease that can't be checked (unsynchronised clock).
    AssignmentMissing,
    /// The profile named in the DoH path or DoT name isn't one the client may use.
    NamedNotPermitted,
    /// The source's link-layer address is the gateway's: a resolver there may be forwarding any
    /// LAN client's query, and nothing verifies that the gateway itself asked.
    GatewayUnverified,
    /// The query came from a local process that also serves DNS here: a resolver forwarding
    /// another client's query without that client's identity.
    SharedResolver,
}

impl Refusal {
    pub const ALL: [Self; 14] = [
        Self::NetworkUnassigned,
        Self::DefaultNone,
        Self::GroupConflict,
        Self::TagConflict,
        Self::DeviceUntagged,
        Self::PendingAdoption,
        Self::AdoptionUnknown,
        Self::UnknownNetwork,
        Self::UnresolvedIdentity,
        Self::AssignmentExpired,
        Self::AssignmentMissing,
        Self::NamedNotPermitted,
        Self::GatewayUnverified,
        Self::SharedResolver,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NetworkUnassigned => "network_unassigned",
            Self::DefaultNone => "default_none",
            Self::GroupConflict => "group_conflict",
            Self::TagConflict => "tag_conflict",
            Self::DeviceUntagged => "device_untagged",
            Self::PendingAdoption => "pending_adoption",
            Self::AdoptionUnknown => "adoption_unknown",
            Self::UnknownNetwork => "unknown_network",
            Self::UnresolvedIdentity => "unresolved_identity",
            Self::AssignmentExpired => "assignment_expired",
            Self::AssignmentMissing => "assignment_missing",
            Self::NamedNotPermitted => "named_not_permitted",
            Self::GatewayUnverified => "gateway_unverified",
            Self::SharedResolver => "shared_resolver",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

fn refusal_token<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Refusal>, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => Refusal::parse(&s),
        _ => None,
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    #[default]
    Allow,
    Block,
    Rewrite,
    Refused,
    Servfail,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    #[default]
    Query,
    Cname,
    /// An A or AAAA address.
    AnswerIp,
    /// An address hint of an HTTPS/SVCB record. Apart from `Svcb`: a target name can read as the
    /// same address.
    SvcbHint,
    /// The target name of an HTTPS/SVCB record.
    Svcb,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    #[default]
    Exact,
    Subs,
    Pattern,
    Rich,
    Ip,
    TempAllow,
    Lookup,
    /// Answered by a forward zone (not a ladder decision).
    Forward,
    /// A special name the edge answers itself (edge.md §4).
    Local,
}

/// What decided a query (api.md §5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reason {
    /// Ladder step (rules.md §5): 1 temporary allow, 2 allow bundle, 3 block bundle, 4 lookup,
    /// 5 response check (with `stage`), 6 default. 0 for forward zones and local names.
    pub step: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
    /// The compiled key (reversed form not used; the name as matched).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub kind: MatchKind,
    pub stage: Stage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_id: Option<String>,
    /// True when the deciding key came from the bundle's cold part.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold: Option<bool>,
    /// The deciding lookup provider (kind `lookup`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// The temporary allow (kind `temp_allow`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_id: Option<String>,
    /// The deciding value at a response-phase stage (a CNAME target, address, or HTTPS/SVCB hint or
    /// target); the stage tells whether it is a name or an address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// `upstream` on a `q` record; `None` for answers the edge makes itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamInfo {
    pub group: String,
    pub upstream: Option<String>,
    pub ms: u32,
    pub cached: bool,
    pub stale: bool,
    /// On a stale answer, the `cause` its EDE 3 carried (`optimistic` or the last upstream
    /// failure: `timeout`, `invalid`, `stale`, `connect`, `down`, `busy`), so core rebuilds the
    /// EXTRA-TEXT `cause=<cause>` the client got. On a SERVFAIL because resolution failed, the
    /// failure's cause, as its EDE 23 carried it; `upstream` stays empty there. Left out on a
    /// fresh answer. Bounded: a token of at most [`MAX_CAUSE`] bytes of `a-z`, `0-9`, `_` and `-`
    /// (a later release may add causes); anything else, including a non-string, reads as
    /// `None` without failing the record.
    ///
    /// Not yet in api.md §5 (owner to add).
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "cause_token")]
    pub cause: Option<String>,
    /// The answering upstream as the edge's configuration held it when the answer was fetched
    /// (the cache key carries the group's generation, so a cached answer's upstream still has
    /// these settings): its IP, TLS name and operator. Core's cross-check stays independent of
    /// who actually answered, even when the edge's configuration lags core's (core.md §8). Left
    /// out without an answering upstream. Bounded: an unparsable IP, a TLS name over 253 bytes
    /// or an operator that isn't 1–64 of `a-z`, `0-9`, `.`, `_`, `-` reads as `None`.
    ///
    /// Not yet in api.md §5 (owner to add).
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lenient_ip")]
    pub ip: Option<std::net::IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "tls_name")]
    pub tls_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "operator_token")]
    pub operator: Option<String>,
}

/// Longest `upstream.tls_host` read from a record.
pub const MAX_TLS_NAME: usize = 253;
/// Longest `upstream.operator` read from a record.
pub const MAX_OPERATOR: usize = 64;

/// True when `s` is an operator name: 1–64 of `a-z`, `0-9`, `.`, `_`, `-`.
pub fn is_operator_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_OPERATOR
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn lenient_ip<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<std::net::IpAddr>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| v.as_str().and_then(|s| s.parse().ok())))
}

fn tls_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| match v {
        serde_json::Value::String(s) if !s.is_empty() && s.len() <= MAX_TLS_NAME && s.is_ascii() => Some(s),
        _ => None,
    }))
}

fn operator_token<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| match v {
        serde_json::Value::String(s) if is_operator_token(&s) => Some(s),
        _ => None,
    }))
}

/// Longest `upstream.cause` read from a record ([`UpstreamInfo::cause`]).
pub const MAX_CAUSE: usize = 32;

/// True when `s` is a cause token core keeps.
pub fn is_cause_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CAUSE
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn cause_token<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| match v {
        serde_json::Value::String(s) if is_cause_token(&s) => Some(s),
        _ => None,
    }))
}

/// `edns` on a `q` record: the parts of the client's OPT its reply depends on, so core rebuilds
/// the reply's size, EDE and padding as the edge chose them (core.md §6). Left out when the query
/// had no OPT. Bounded by its types (a `u16` and a flag); unknown members are ignored.
///
/// Not yet in api.md §5 (owner to add): `{"udp": 1232, "pad": true}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EdnsInfo {
    /// The client's UDP payload size as the edge read it from the OPT (0–65535). A reader
    /// treats a value below 512 as 512 (RFC 6891 §6.2.5), as the edge does; the edge writes
    /// 512 or more.
    pub udp: u16,
    /// The query carried a Padding option (RFC 7830): a DoT or DoH reply was padded.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub pad: bool,
}

/// Why the firewall ensure point replaced an answer by SERVFAIL (edge-firewall.md §3): a fixed
/// set, the same in the record (`fw.servfail`), the reply's EDE (`cause=fw_<cause>`) and the
/// `fw_servfail` counter's `cause`. Ordered so that the largest of several is the one reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FwRefusal {
    /// `confirm_before_answer`: no ack, within `firewall.ack_wait_ms`, for an entry the answer
    /// needs.
    AckTimeout,
    /// `confirm_before_answer`: the helper can't be asked (its connection is down, or the edge's
    /// queue to it is full).
    HelperUnreachable,
    /// `confirm_before_answer`: the helper refused an entry the answer needs, for a reason other
    /// than the set being full (`fw.helper` has its word for it).
    HelperError,
    /// The set, or the client's share of it, has no room, and the profile says
    /// `on_full: servfail` or `confirm_before_answer`.
    SetFull,
    /// The client's address belongs to another device now.
    AddressChanged,
}

impl FwRefusal {
    /// Every cause, in order.
    pub const ALL: [FwRefusal; 5] = [
        FwRefusal::AckTimeout,
        FwRefusal::HelperUnreachable,
        FwRefusal::HelperError,
        FwRefusal::SetFull,
        FwRefusal::AddressChanged,
    ];

    /// The cause as the record and the counter name it.
    pub fn as_str(self) -> &'static str {
        match self {
            FwRefusal::AckTimeout => "ack_timeout",
            FwRefusal::HelperUnreachable => "helper_unreachable",
            FwRefusal::HelperError => "helper_error",
            FwRefusal::SetFull => "set_full",
            FwRefusal::AddressChanged => "address_changed",
        }
    }

    /// The reply's EDE cause text: `fw_<cause>`.
    pub fn ede_cause(self) -> &'static str {
        match self {
            FwRefusal::AckTimeout => "fw_ack_timeout",
            FwRefusal::HelperUnreachable => "fw_helper_unreachable",
            FwRefusal::HelperError => "fw_helper_error",
            FwRefusal::SetFull => "fw_set_full",
            FwRefusal::AddressChanged => "fw_address_changed",
        }
    }

    /// The entry may be there on a retry: the helper wasn't heard from in time (the reply's EDE
    /// is 14 *Not Ready*; the other causes carry EDE 0 *Other*).
    pub fn not_ready(self) -> bool {
        matches!(self, FwRefusal::AckTimeout | FwRefusal::HelperUnreachable)
    }
}

/// `fw` on a `q` record: what the firewall ensure point did for the answer. Present when it
/// added entries or replaced the answer by SERVFAIL.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FwInfo {
    pub added: u32,
    /// The answer was replaced by SERVFAIL, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub servfail: Option<FwRefusal>,
    /// With `servfail: helper_error`: the helper's reason for refusing the entry, as it gave it
    /// (at most 64 bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helper: Option<String>,
}

/// Timings in µs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Timings {
    pub total: u64,
    pub filter: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<Box<RequestTrace>>,
}

impl<'de> Deserialize<'de> for Timings {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::read(d, RequestTrace::from_json)
    }
}

impl Timings {
    /// In a JSON wire record the decoder can borrow the optional field, even if it is too
    /// large to retain. The internally tagged LogRecord deserializer cannot borrow raw JSON.
    pub fn from_wire<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::read(d, |raw: &serde_json::value::RawValue, total| {
            if raw.get().len() > MAX_TRACE_BYTES || !raw.get().starts_with('{') {
                return None;
            }
            serde_json::from_str::<RequestTrace>(raw.get())
                .ok()?
                .validated(total)
        })
    }

    fn read<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
        d: D,
        parse: impl FnOnce(T, u64) -> Option<RequestTrace>,
    ) -> Result<Self, D::Error> {
        use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Total,
            Filter,
            Trace,
            #[serde(other)]
            Other,
        }

        struct Reported<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Reported<T> {
            type Value = (u64, u64, Option<T>);

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("query timings")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                Ok((
                    seq.next_element()?.unwrap_or_default(),
                    seq.next_element()?.unwrap_or_default(),
                    seq.next_element()?,
                ))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let (mut total, mut filter, mut trace) = (None, None, None);
                let mut saw_trace = false;
                while let Some(field) = map.next_key()? {
                    match field {
                        Field::Total if total.is_some() => return Err(de::Error::duplicate_field("total")),
                        Field::Filter if filter.is_some() => {
                            return Err(de::Error::duplicate_field("filter"));
                        }
                        Field::Total => total = Some(map.next_value()?),
                        Field::Filter => filter = Some(map.next_value()?),
                        Field::Trace if !saw_trace => {
                            trace = Some(map.next_value()?);
                            saw_trace = true;
                        }
                        Field::Trace => {
                            // Duplicate traces are ambiguous. Discard them while retaining the query.
                            map.next_value::<IgnoredAny>()?;
                            trace = None;
                        }
                        Field::Other => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok((total.unwrap_or_default(), filter.unwrap_or_default(), trace))
            }
        }
        let (total, filter, trace) = d.deserialize_struct(
            "Timings",
            &["total", "filter", "trace"],
            Reported(std::marker::PhantomData),
        )?;
        Ok(Self {
            total,
            filter,
            trace: trace.and_then(|t| parse(t, total)).map(Box::new),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LookupVerdict {
    #[default]
    Block,
    Clean,
    Unknown,
    Timeout,
    Error,
    Rejected,
}

/// A request-relative waterfall. IDs are zero-based positions in the retained span array.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RequestTrace {
    pub spans: Vec<TraceSpan>,
    pub truncated: bool,
    /// Listener observation on the request clock, after the pipeline timing has stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<ReplyDelivery>,
}

/// Completion of a previously emitted query. The timestamp and boot identify the
/// original query partition; the observation has its own sequence for shipping.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    #[serde(flatten)]
    pub h: RecordHeader,
    pub query_seq: u64,
    pub delivery: ReplyDelivery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ReplyDelivery {
    pub start_us: u64,
    pub end_us: u64,
    pub outcome: DeliveryOutcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryOutcome {
    Sent,
    Failed,
    Cancelled,
    HttpHandoff,
}

pub const MAX_TRACE_SPANS: usize = 32;
pub const MAX_TRACE_SOURCE: usize = 128;
pub const MAX_TRACE_BYTES: usize = 48 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TraceSpan {
    pub id: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<u8>,
    pub operation: std::borrow::Cow<'static, str>,
    pub start_us: u64,
    pub duration_us: u64,
    pub outcome: std::borrow::Cow<'static, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<std::sync::Arc<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<std::borrow::Cow<'static, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fail_mode: Option<crate::edge_config::FailMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached: Option<bool>,
}

impl RequestTrace {
    /// Read an optional trace from a shipped record or retained partition. Reject the extension
    /// independently of the surrounding query if its bounds, identities or timing tree are invalid.
    pub fn from_json(value: serde_json::Value, total: u64) -> Option<Self> {
        let spans = value.get("spans")?.as_array()?;
        if spans.len() > MAX_TRACE_SPANS || serde_json::to_vec(&value).ok()?.len() > MAX_TRACE_BYTES {
            return None;
        }
        serde_json::from_value::<Self>(value).ok()?.validated(total)
    }

    fn validated(self, total: u64) -> Option<Self> {
        if self.spans.len() > MAX_TRACE_SPANS
            || self
                .delivery
                .is_some_and(|d| d.start_us < total || d.end_us < d.start_us)
        {
            return None;
        }
        let token = |s: &str| {
            !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        };
        for (i, s) in self.spans.iter().enumerate() {
            let end = s.start_us.checked_add(s.duration_us)?;
            if usize::from(s.id) != i
                || end > total
                || !token(&s.operation)
                || !token(&s.outcome)
                || s.role.as_deref().is_some_and(|r| !token(r))
                || s.source.as_deref().is_some_and(|x| x.len() > MAX_TRACE_SOURCE)
            {
                return None;
            }
            if let Some(id) = s.parent {
                let p = self.spans[..i].get(usize::from(id))?;
                if s.start_us < p.start_us || end > p.start_us.checked_add(p.duration_us)? {
                    return None;
                }
            }
        }
        Some(self)
    }
}

/// One sync lookup's result on a `q` record.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LookupItem {
    pub provider: String,
    pub verdict: LookupVerdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub cached: bool,
    /// When the provider answered; only a provider's answer carries it.
    #[serde(with = "crate::time::micros_opt", skip_serializing_if = "Option::is_none")]
    pub obtained_at: Option<Timestamp>,
    /// The provider's `cache_generation` the verdict was obtained under.
    #[serde(rename = "gen")]
    pub generation: String,
    pub ms: u32,
    pub timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected: Option<bool>,
    pub retry: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

/// One trial bundle that matched an answered query on the edge (observation only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialMatch {
    pub bundle: String,
    pub head: String,
    pub stage: Stage,
    pub key: String,
}

/// A query record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QueryRecord {
    #[serde(flatten)]
    pub h: RecordHeader,
    #[serde(default)]
    pub listener: String,
    #[serde(default)]
    pub proto: Proto,
    /// The source address.
    #[serde(default)]
    pub source_addr: String,
    /// The client's name, else the device's MAC, else `None`.
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    /// How the edge chose `profile`; `None` from a release that doesn't say, and for a record
    /// without a profile. A value this release doesn't know (a later release may add ways)
    /// reads as `None`, and the record still parses.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "selected_token"
    )]
    pub selected: Option<Selected>,
    /// The link-layer address the edge saw for the source on its ingress link (
    /// #729): kept even when `device` names a client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// The UniFi network the query arrived from (its id), as the applied assignment maps the
    /// ingress link or routed address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The UniFi assignment (its id) the choice was made under: replay reads that exact one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment: Option<String>,
    /// Why the edge refused to choose a profile; `None` otherwise.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "refusal_token"
    )]
    pub refusal: Option<Refusal>,
    /// The device's edge-scoped stable identity (#729): the key the edge counts its limits and
    /// holds its temporary allows by, `mac:<mac>` or `addr:<address>`. A randomised (locally
    /// administered) MAC is a device of its own, and an address alone never names one beyond its
    /// own records. `None` when the edge doesn't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key: Option<String>,
    /// The ingress link index the edge saw for the query, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<u32>,
    /// Log-text name (`names` module).
    #[serde(default)]
    pub qname: String,
    #[serde(default)]
    pub qtype: String,
    /// The client's DO bit.
    #[serde(default, rename = "do")]
    pub dnssec_ok: bool,
    #[serde(default)]
    pub rcode: String,
    #[serde(default)]
    pub decision: Decision,
    #[serde(default)]
    pub reason: Option<Reason>,
    #[serde(default)]
    pub answers: Vec<String>,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub cname: Vec<String>,
    #[serde(default)]
    pub lookups: Vec<LookupItem>,
    #[serde(default)]
    pub upstream: Option<UpstreamInfo>,
    #[serde(default)]
    pub fw: Option<FwInfo>,
    #[serde(default)]
    pub us: Timings,
    #[serde(default)]
    pub versions: Versions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_id: Option<String>,
    #[serde(
        default,
        with = "crate::time::micros_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub received_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_s: Option<u32>,
    /// The reply the client got (base64 wire, ≤ 2 KiB decoded), only on replies the edge made
    /// or added to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tc: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cold_unchecked: Vec<String>,
    /// The client's OPT as the reply depends on it ([`EdnsInfo`]); `None` when the query had
    /// none. Not yet in api.md §5 (owner to add).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edns: Option<EdnsInfo>,
    /// The activation attempt whose published snapshot served this query (#153 §4). Left out
    /// outside an activation attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    /// Monotonic publication id within the edge boot for the snapshot that served this query
    /// (#153 §4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_id: Option<u64>,
    /// True when a response-stage temporary allow decided an item of this query (#153 §4):
    /// core's transition replay treats the record as indeterminate because temporary allows are
    /// outside the published manifest.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temp_allowed: bool,
    /// Seconds the temporary allow an answer passed on had left, which capped the TTLs the client
    /// got (also a stale answer's). Left out when no such allow decided, or it has no end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_cap: Option<u32>,
    /// Active trial bundles on the profile that would have blocked (or rewritten on query name)
    /// this answered query. Each matching trial bundle appears at most once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trials: Vec<TrialMatch>,
    /// True when this record was emitted solely because `trials` was non-empty while the
    /// profile's `query_log` did not keep ordinary allowed queries.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trial_only: bool,
}

impl QueryRecord {
    /// [`allowed_late`] for this record.
    pub fn allowed_late(&self) -> bool {
        allowed_late(self.decision, self.reason.as_ref().map(|r| (r.step, r.kind)))
    }

    /// [`real_answer`] for this record: its reply carried records when it names a `response` or
    /// a preview of answers, targets or a CNAME chain.
    pub fn real_answer(&self) -> bool {
        real_answer(
            self.decision,
            self.reason.as_ref().map(|r| (r.step, r.kind)),
            self.rcode.eq_ignore_ascii_case("NOERROR"),
            self.response.is_some()
                || !self.answers.is_empty()
                || !self.targets.is_empty()
                || !self.cname.is_empty(),
        )
    }
}

/// Allowed at ladder step 3 or later (core.md §7 Sources (b), (c): what core's async lookups and
/// re-checks take): not forwarded or a local name (step 0), not let through by a temporary allow
/// (1) or an allow bundle (2). `reason` is the record's `(step, kind)`; none means the default
/// allow (step 6). The one rule for the edge (which `check` records to send) and core (what a `q`
/// or `check` record queues).
pub fn allowed_late(decision: Decision, reason: Option<(u8, MatchKind)>) -> bool {
    decision == Decision::Allow
        && match reason {
            None => true,
            Some((step, kind)) => {
                step >= 3 && !matches!(kind, MatchKind::Forward | MatchKind::Local | MatchKind::TempAllow)
            }
        }
}

/// A real answer (core.md §7: what is checked against lookup providers' Blocks for
/// `category_answered`): NOERROR, and allowed, or rewritten with records (a `$dnsrewrite` that
/// returns only an rcode counts as a block); not a name Picket never filters (ladder step 0): a
/// managed name the edge answered itself (`local`) or a forward zone's (`forward`), as a provider's
/// Block would have changed nothing. `reason` is the record's `(step, kind)`, as
/// [`allowed_late`]'s. The one rule for the edge and core, with
/// `picket_wire::log::checked_answer`, which also leaves out private-range reverse names.
pub fn real_answer(
    decision: Decision,
    reason: Option<(u8, MatchKind)>,
    noerror: bool,
    has_records: bool,
) -> bool {
    noerror
        && !matches!(reason, Some((0, MatchKind::Local | MatchKind::Forward)))
        && match decision {
            Decision::Allow => true,
            Decision::Rewrite => has_records,
            Decision::Block | Decision::Refused | Decision::Servfail => false,
        }
}

/// A query core checks after the answer although its profile's `query_log` keeps no `q` record of it
/// (edge.md §11; decision record 0042). The edge sends one only for a profile in
/// `EdgeConfig.checks`, and only for what that profile's checks take, so it carries just what
/// core's checks use: no client, device or listener. Not stored in the log partitions (nothing
/// searchable); core applies it to its lookups and alerts before the ack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRecord {
    #[serde(flatten)]
    pub h: RecordHeader,
    pub profile: String,
    /// Log-text name (`names` module).
    pub qname: String,
    pub qtype: String,
    /// [`allowed_late`]: core's async lookups and re-checks take it (the profile's
    /// `checks.allowed_late`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub late: bool,
    /// A real answer whose name a provider could block (`picket_wire::log::checked_answer`):
    /// core checks it against lookup providers' Blocks (the profile's `checks.answers`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub answer: bool,
}

/// An upstream answer `q` records reference by `answer_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerRecord {
    #[serde(flatten)]
    pub h: RecordHeader,
    /// First 16 hex characters of the BLAKE3 of the decoded `wire`.
    pub id: String,
    /// The scrubbed answer, base64, ≤ 4 KiB decoded.
    pub wire: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AllowAction {
    #[default]
    Created,
    Changed,
    Revoked,
    Expired,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AllowKind {
    #[default]
    Dns,
    Ip,
}

/// A temporary allow created, changed, revoked or expired (edge.md §12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowRecord {
    #[serde(flatten)]
    pub h: RecordHeader,
    #[serde(default)]
    pub action: AllowAction,
    #[serde(default)]
    pub allow_id: String,
    #[serde(default)]
    pub source_addr: String,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub kind: AllowKind,
    /// The name (DNS) or IP.
    #[serde(default)]
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdomains: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_id: Option<String>,
    /// The profile stored with a DNS allow's block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, with = "crate::time::micros_opt")]
    pub expires_at: Option<Timestamp>,
    /// `extension`, `core`, `config` or `expiry`.
    #[serde(default)]
    pub via: String,
}

/// The late answer to a sync lookup that timed out (edge.md §10).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LookupRecord {
    #[serde(flatten)]
    pub h: RecordHeader,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub qname: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub verdict: LookupVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, with = "crate::time::micros_opt")]
    pub obtained_at: Option<Timestamp>,
    #[serde(default)]
    #[serde(rename = "gen")]
    pub generation: String,
    #[serde(default)]
    pub ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConditionChange {
    #[default]
    Appeared,
    Cleared,
}

/// One change to an edge condition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConditionRecord {
    #[serde(flatten)]
    pub h: RecordHeader,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default)]
    pub change: ConditionChange,
    #[serde(with = "crate::time::micros")]
    pub time: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

/// A one-off event. `kind` selects the meaning of `fields`; core ignores unknown kinds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EventRecord {
    #[serde(flatten)]
    pub h: RecordHeader,
    pub kind: String,
    #[serde(flatten)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

/// Event kinds (api.md §5).
pub mod event_kind {
    pub const ACTIVATED: &str = "activated";
    /// An activation attempt opened a transition window (#153 §4): `{attempt_id,
    /// previous_object?, target_object, seq_start, mode?, leftover_objects?}`.
    pub const ACTIVATION_STARTED: &str = "activation_started";
    /// An activation attempt swapped its config live and closed its transition window (#153 §4):
    /// `{attempt_id, previous_object?, target_object, seq_start, seq_end}`.
    pub const ACTIVATION_COMPLETED: &str = "activation_completed";
    /// A failed activation went back to the state it started from (#153 §3.7, §4): its last
    /// publication is that state exactly and closes its transition window. `{object, target,
    /// attempt_id?, previous_object?, target_object?, seq_start?, seq_end?}`.
    pub const ACTIVATION_REVERTED: &str = "activation_reverted";
    pub const ACTIVATION_FAILED: &str = "activation_failed";
    /// An activation went ahead without the normal path's protection (#153 §3.5, §3.7, §3.9),
    /// once per attempt and `reason` (a detached verdict set once per set). `target` is the
    /// object the attempt activates.
    /// - `headroom`, a verdict set: `{verdict_set, head, part, reason, peak_bytes,
    ///   headroom_bytes}`. The step didn't fit the free headroom beside the running set, so that
    ///   set was detached first and lookups went to the provider until the new one went live.
    /// - `headroom`, bundles (a degraded transition): `{target, reason, bundles, parts, taint,
    ///   peak_bytes, headroom_bytes, dropped}`. The staged step (`peak_bytes`) didn't fit the free
    ///   headroom (`headroom_bytes`), so `bundles` swap part by part before the config (`parts`
    ///   and `taint`, by bundle: the parts, and why each staged), with the protections that fit
    ///   (`dropped`: those that didn't, as `bundle: why`). A name both revisions allow can be
    ///   blocked meanwhile.
    /// - `after_degraded`: `{target, reason, leftover_of}`. The attempt runs from a leftover, so
    ///   it is degraded even when it fits: the state the failed revert of `leftover_of` left, or
    ///   (`leftover_of` null) a start from disk's.
    /// - `start_from_disk`: `{target, reason, bundles, attempt_id, previous_object,
    ///   leftover_objects, seq_start}`. A start from disk serves other than its stored config:
    ///   `bundles` whose stored head loads from neither the store nor core, each `{head, serves,
    ///   reason}`: what serves instead is the record's head, or nothing (`serves` null, the
    ///   bundle left out). With such bundles, a name can be answered otherwise than either
    ///   revision would until the next config swap, every attempt meanwhile is `after_degraded`,
    ///   and the leftover's queries carry `attempt_id`: the window core judges against
    ///   `previous_object` (the stored config's object), with the objects whose maps name a head
    ///   served instead as `leftover_objects`.
    /// - `revert_headroom`: `{target, reason, step, peak_bytes, revert_peak_bytes,
    ///   headroom_bytes, steps}`. `step` is taken although undoing it doesn't fit
    ///   (`revert_peak_bytes`, null when it can't be costed), so a revert reaching it may stop
    ///   there; `steps` lists every such step of the attempt.
    /// - `kept_headroom`: `{target, reason, bundles}`. `bundles` change over, or go back, without the
    ///   version they ran beside them, as it doesn't fit: a name that both versions block can be answered
    ///   meanwhile. Once for the bundles that lose it together; `target` is null in an undo that no attempt
    ///   is open for.
    pub const ACTIVATION_UNSTAGED: &str = "activation_unstaged";
    /// A failed activation can't go back to the state it started from (#153 §3.7): a permanent
    /// failure of its revert, or the third. The edge keeps serving a step state of the attempt
    /// (safe for both revisions, a leftover); later attempts try the revert first, then run from
    /// the leftover. `{target, reason, tries}`. Raised once per leftover.
    pub const RECOVERY_UNAVAILABLE: &str = "recovery_unavailable";
    pub const UPDATE_OK: &str = "update_ok";
    pub const UPDATE_FAILED: &str = "update_failed";
    pub const RULES_REPAIRED: &str = "rules_repaired";
    pub const PANIC: &str = "panic";
    pub const PAGE_FILE_REFETCHED: &str = "page_file_refetched";
    /// picket-edge-helper answered `hello` with another protocol version (edge-firewall.md §4),
    /// so the edge refused to run: `{helper_proto, edge_proto, helper_version, connection}`,
    /// `connection` being `control` or `fast` (whichever saw it first), once per start. The edge
    /// exits before it binds a listener or says ready, so the record usually reaches core from
    /// the spool once a compatible edge runs again (an update rolled back, a repaired install).
    pub const HELPER_PROTOCOL_MISMATCH: &str = "helper_protocol_mismatch";
    /// The edge stopped cleanly while Picket's managed DNS redirects point at it
    /// (#729 §5): those networks' DNS fails until it returns. `{networks}`: the controller ids.
    pub const UNIFI_REDIRECT_STOP: &str = "unifi_redirect_stop";
    /// A DoT or DoH listener refused a client that can't make a TLS 1.3 handshake with it
    /// (listeners speak only TLS 1.3): `{listener, transport, client, device, mac?, sni?,
    /// offered, refused, unlogged?}`, at most one per listener and device an hour. `device` is
    /// as on `q` records; `mac` is the device's MAC when the edge knows it; `sni` is there when
    /// the handshake got far enough to read it. `offered` is one of [`super::tls_offered`];
    /// `refused` counts the handshakes refused since the previous record for that listener and
    /// device, this one included; `unlogged` counts refusals of other devices the edge's table
    /// had no room for since its previous record.
    pub const TLS_VERSION_REFUSED: &str = "tls_version_refused";
    /// TLS refusals the edge counted but could attribute to no device (its table had no room)
    /// and no `tls_version_refused` record carried, reported on a clean stop: `{unlogged}`. It
    /// names no device and raises no alert.
    pub const TLS_REFUSALS_UNLOGGED: &str = "tls_refusals_unlogged";
    /// A client connected to a name Picket blocks for it, over an address that was open
    /// (`docs/decisions/0330-names-seen-by-a-sensor.md`): `{source, source_addr, device, mac, name,
    /// server, port, seen_in, last, profile, bundle, head, key, connections}`, for a device and name
    /// at once and then at most once an hour. `source` says who saw it (`sensor`), `seen_in` where
    /// the name was read ([`crate::sensor::Kind`]); `connections` counts those since the previous
    /// record, the latest at `last`; `bundle`, `head` and `key` are the rule that blocks the name.
    pub const BLOCKED_NAME_REACHED: &str = "blocked_name_reached";
}

/// Why a client couldn't make a TLS 1.3 handshake (`tls_version_refused` events), as the
/// listener's TLS library refused its ClientHello.
pub mod tls_offered {
    /// TLS 1.2: a hello without `supported_versions` whose legacy version is TLS 1.2.
    pub const TLS12: &str = "tls12";
    /// TLS 1.1 or older: a hello without `supported_versions` whose legacy version is older.
    pub const TLS11_OR_OLDER: &str = "tls11_or_older";
    /// A `supported_versions` list without TLS 1.3 (what else it lists isn't read).
    pub const NO_TLS13: &str = "no_tls13";
    /// A hello without `signature_algorithms`, refused before its versions are looked at: what
    /// TLS 1.1 and older clients send (the extension came with TLS 1.2), some minimal TLS 1.2
    /// ones, and a TLS 1.3 client offering only a PSK (RFC 8446 §9.2). It claims no version.
    /// The record carries no SNI: rustls reads one, but hands the edge only its error.
    pub const NO_SIGNATURE_ALGORITHMS: &str = "no_signature_algorithms";
}

// ---------------------------------------------------------------------------------------------
// versions (api.md §5)

/// The config version and, per bundle, the head each active part came from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Versions {
    /// Short config id.
    pub config: String,
    pub bundles: BTreeMap<String, BundleVersion>,
    #[serde(skip_serializing_if = "NotLoaded::is_empty")]
    pub not_loaded: NotLoaded,
    /// The allow lists a degraded transition's transitional runtime serves (#153 §3.9, §6.8):
    /// profile → its allow list as served, the running config's followed by the bundles only the
    /// target's list names, for each profile whose list grows. Empty otherwise: each profile
    /// allows by the published config's list.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub transitional: BTreeMap<String, Vec<String>>,
}

/// A plain short head id when every part of that head is active; otherwise the parts.
#[derive(schemars::JsonSchema, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BundleVersion {
    Plain(String),
    Parts(BundleParts),
}

#[derive(schemars::JsonSchema, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BundleParts {
    /// The head being activated (or the last one, if activation stopped part-way).
    pub head: String,
    /// Shard number → head.
    pub shards: BTreeMap<String, String>,
    /// Cold shard number → head, or `[previous, new]` mid-move.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub cold_shards: BTreeMap<String, ColdShardVersion>,
    /// IP shard id (`v4/45`, `v6`) → head.
    pub ip_shards: BTreeMap<String, String>,
    /// Segment name (`patterns.bin`, `rich.json`) → head.
    pub segments: BTreeMap<String, String>,
    /// The heads whose overrides the bundle's activation layer holds, in layer order (#153 §6.8):
    /// each one's allow items decide beside the parts until the config swap drops the layer.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub transition: Vec<String>,
    /// In union mode (#153 §3.5, §6.8): the version the bundle ran before, retained until the
    /// config swap, as its own `versions` entry (a plain head, or its parts when it was mixed).
    /// What it allows still allows, after this version (an allow-list bundle; in a degraded
    /// transition, an exclusion from a lookup scope too).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<Box<BundleVersion>>,
    /// `previous` is a block or scope bundle's, and what it blocks is still blocked, after this version.
    /// Without it, `previous` is asked only for what it allows (an allow bundle) or excludes from a lookup
    /// scope (a block bundle that one names).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub previous_blocks: bool,
}

#[derive(schemars::JsonSchema, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ColdShardVersion {
    One(String),
    /// `[previous head, new head]`: the union of both, mid-move.
    Moving([String; 2]),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NotLoaded {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cold: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub verdict_sets: Vec<String>,
}

impl NotLoaded {
    pub fn is_empty(&self) -> bool {
        self.cold.is_empty() && self.verdict_sets.is_empty()
    }
}

/// The ack core returns for a batch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogsAck {
    pub acked: AckPoint,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AckPoint {
    pub boot: String,
    pub seq: u64,
}

/// Parses one JSON line; unknown record kinds yield `LogRecord::Unknown`.
pub fn parse_line(line: &str) -> Result<LogRecord, serde_json::Error> {
    serde_json::from_str(line)
}

/// Maps an event's extra fields; a small helper for building `EventRecord`s.
pub fn event_fields(pairs: &[(&str, serde_json::Value)]) -> serde_json::Map<String, serde_json::Value> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values Core doesn't know read as absent, without losing the record.
    #[test]
    fn an_answering_upstreams_names_are_bounded() {
        let read = |field: &str, value: serde_json::Value| {
            serde_json::from_value::<UpstreamInfo>(serde_json::json!({ field: value })).unwrap()
        };
        let long = "o".repeat(MAX_OPERATOR);
        for (value, kept) in [
            (serde_json::json!("quad9_a.b-1"), true),
            (serde_json::json!(long), true),
            (serde_json::json!(format!("{long}o")), false),
            (serde_json::json!(""), false),
            (serde_json::json!("Quad9"), false),
            (serde_json::json!("a b"), false),
            (serde_json::json!(9), false),
        ] {
            let operator = read("operator", value.clone()).operator;
            assert_eq!(operator.as_deref(), value.as_str().filter(|_| kept), "{value}");
        }
        let long = "n".repeat(MAX_TLS_NAME);
        for (value, kept) in [
            (serde_json::json!("dns.example"), true),
            (serde_json::json!(long), true),
            (serde_json::json!(format!("{long}n")), false),
            (serde_json::json!(""), false),
            (serde_json::json!("dns.exämple"), false),
            (serde_json::json!(null), false),
        ] {
            let name = read("tls_host", value.clone()).tls_host;
            assert_eq!(name.as_deref(), value.as_str().filter(|_| kept), "{value}");
        }
    }

    #[test]
    fn an_unknown_refusal_leaves_the_record() {
        let read = |refusal: &str| {
            let record = format!("{},\"refusal\":{refusal}}}", EXAMPLE.strip_suffix('}').unwrap());
            serde_json::from_str::<QueryRecord>(&record).unwrap().refusal
        };
        assert_eq!(read("\"device_untagged\""), Some(Refusal::DeviceUntagged));
        assert_eq!(read("\"a_later_reason\""), None);
        assert_eq!(read("7"), None);
    }

    const EXAMPLE: &str = r#"{"t":"q","ts":"2026-11-13T10:22:01.123456Z","boot":"7f3a91","seq":1042,"listener":"lan-dns","proto":"udp",
 "source_addr":"192.168.1.140","device":"emma-tablet","profile":"kids","qname":"ads.example.com","qtype":"A","do":false,"rcode":"NOERROR",
 "decision":"block","reason":{"step":3,"bundle":"block-common","key":"example.com","kind":"subs","stage":"query","block_id":"k3j9q2"},
 "answers":["0.0.0.0"],"targets":[],"truncated":false,"cname":[],"lookups":[],
 "upstream":null,"fw":null,"us":{"total":41,"filter":6},
 "versions":{"config":"9f3a91c27d0e4b6a","bundles":{"allow-common":"4be1d2a07c9e3f15","block-common":{"head":"c02f7a9e1b4d6e83",
   "shards":{"0":"c02f7a9e1b4d6e83","1":"71d9e0b3a4c25f68"},"ip_shards":{"v4/45":"c02f7a9e1b4d6e83","v6":"c02f7a9e1b4d6e83"},
   "segments":{"patterns.bin":"c02f7a9e1b4d6e83","rich.json":"c02f7a9e1b4d6e83"}}}}}"#;

    #[test]
    fn aggregate_timings_keep_their_wire_format() {
        let expected = Timings {
            total: 41,
            filter: 6,
            trace: None,
        };
        for raw in [r#"{"extra":true,"filter":6,"total":41}"#, "[41,6]"] {
            assert_eq!(serde_json::from_str::<Timings>(raw).unwrap(), expected);
        }
        for raw in [
            r#"{"total":1,"total":2}"#,
            r#"{"filter":3,"filter":4}"#,
            r#"{"total":"bad"}"#,
        ] {
            assert!(serde_json::from_str::<Timings>(raw).is_err());
        }
    }

    #[test]
    fn invalid_waterfalls_leave_the_query_usable() {
        use serde_json::json;
        let span = json!({"id":0,"operation":"resolution","start_us":2,"duration_us":12,"outcome":"answer"});
        let tree = |spans: Vec<serde_json::Value>| json!({"truncated":false,"spans":spans});
        let mut invalid = vec![
            json!("unavailable"),
            tree(vec![span.clone(); MAX_TRACE_SPANS + 1]),
        ];
        for delivery in [
            json!({"start_us":40,"end_us":42,"outcome":"sent"}),
            json!({"start_us":45,"end_us":42,"outcome":"failed"}),
            json!({"start_us":41,"end_us":42,"outcome":"unknown"}),
        ] {
            let mut bad = tree(vec![span.clone()]);
            bad["delivery"] = delivery;
            invalid.push(bad);
        }
        for (field, value) in [
            ("source", json!("s".repeat(MAX_TRACE_SOURCE + 1))),
            ("parent", json!(0)),
            ("id", json!(1)),
            ("operation", json!("invalid operation")),
            ("fail_mode", json!("future")),
            ("start_us", json!(u64::MAX)),
            ("duration_us", json!(42)),
            ("outcome", json!(true)),
        ] {
            let mut bad = span.clone();
            bad[field] = value;
            invalid.push(tree(vec![bad]));
        }
        let mut child = span.clone();
        child["id"] = json!(1);
        child["parent"] = json!(0);
        child["start_us"] = json!(3);
        invalid.push(tree(vec![span.clone(), child]));
        let mut oversized = tree(vec![span.clone()]);
        oversized["extension"] = json!("z".repeat(MAX_TRACE_BYTES));
        invalid.push(oversized);
        for trace in invalid {
            let mut query: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
            query["us"]["trace"] = trace;
            let LogRecord::Query(q) = serde_json::from_value(query).unwrap() else {
                panic!("expected a query")
            };
            assert_eq!(q.us.total, 41);
            assert!(q.us.trace.is_none());
        }

        let spans = (0..MAX_TRACE_SPANS)
            .map(|id| {
                let mut s = span.clone();
                s["id"] = json!(id);
                s["source"] = json!("\0".repeat(MAX_TRACE_SOURCE));
                s["role"] = json!("r".repeat(32));
                s
            })
            .collect();
        let worst_source = tree(spans);
        assert!(serde_json::to_vec(&worst_source).unwrap().len() <= MAX_TRACE_BYTES);
        assert!(RequestTrace::from_json(worst_source, 14).is_some());
    }

    #[test]
    fn example_q_record() {
        let line = EXAMPLE.replace('\n', "");
        let r = parse_line(&line).unwrap();
        let LogRecord::Query(q) = &r else {
            panic!("not a q record")
        };
        assert_eq!(q.h.seq, 1042);
        assert_eq!(q.decision, Decision::Block);
        assert_eq!(q.reason.as_ref().unwrap().kind, MatchKind::Subs);
        assert!(matches!(
            q.versions.bundles["allow-common"],
            BundleVersion::Plain(_)
        ));
        let BundleVersion::Parts(p) = &q.versions.bundles["block-common"] else {
            panic!()
        };
        assert_eq!(p.shards["1"], "71d9e0b3a4c25f68");
        let back = serde_json::to_string(&r).unwrap();
        assert_eq!(parse_line(&back).unwrap(), r);
    }

    #[test]
    fn other_records() {
        for line in [
            r#"{"t":"allow","ts":"2026-11-13T10:22:01.123456Z","boot":"7f3a91","seq":1050,"action":"created","allow_id":"a-19","source_addr":"192.168.1.140","device":"emma-tablet","kind":"ip","target":"100.100.100.100","expires_at":"2026-11-13T11:22:01.000000Z","via":"extension"}"#,
            r#"{"t":"answer","ts":"2026-11-13T10:22:01.874213Z","boot":"7f3a91","seq":1051,"id":"5be0c4a19d72e368","wire":"AAGBgAABAAEAAAAB"}"#,
            r#"{"t":"lookup","ts":"2026-11-13T10:22:01.874213Z","boot":"7f3a91","seq":1052,"profile":"adults","qname":"bad.example.org","provider":"q9","verdict":"block","reason":"blocked","obtained_at":"2026-11-13T10:22:02.118204Z","gen":"b71e4d09a2c63f58","ms":171,"detail":{"server":"9.9.9.9"}}"#,
            r#"{"t":"event","ts":"2026-11-13T10:22:01.874213Z","boot":"7f3a91","seq":1053,"kind":"activation_failed","bundle":"block-common","head":"c02f7a9e1b4d6e83","part":"shards/1","stage":"verify","reason":"blake3 mismatch"}"#,
            r#"{"t":"condition","ts":"2026-11-13T10:22:01.874213Z","boot":"7f3a91","seq":1054,"kind":"upstream_down","key":"cloudflare","change":"appeared","time":"2026-11-13T10:22:00.000000Z"}"#,
            r#"{"t":"check","ts":"2026-11-13T10:22:01.874213Z","boot":"7f3a91","seq":1055,"profile":"adults","qname":"new.example.org","qtype":"A","late":true,"answer":true}"#,
        ] {
            let r = parse_line(line).unwrap();
            assert!(r.header().is_some(), "{line}");
            let back = serde_json::to_string(&r).unwrap();
            assert_eq!(parse_line(&back).unwrap(), r);
        }
        let LogRecord::Event(e) = parse_line(r#"{"t":"event","ts":"2026-11-13T10:22:01.874213Z","boot":"b","seq":1,"kind":"panic","task":"x"}"#).unwrap() else { panic!() };
        assert_eq!(e.fields["task"], "x");
        assert_eq!(parse_line(r#"{"t":"future","x":1}"#).unwrap(), LogRecord::Unknown);
    }

    /// `edns` and `upstream.cause` (core.md §6 rebuilds a reply's size, EDE and padding from
    /// them) are optional: records without them still parse, and they round-trip.
    #[test]
    fn reply_rebuild_fields() {
        let line = EXAMPLE.replace('\n', "");
        let LogRecord::Query(q) = parse_line(&line).unwrap() else {
            panic!()
        };
        assert_eq!(q.edns, None);
        let with = line.replace(
            r#""upstream":null"#,
            r#""edns":{"udp":1232,"pad":true},"upstream":{"group":"cloudflare","upstream":"cf-dot-1","ms":0,"cached":true,"stale":true,"cause":"timeout"}"#,
        );
        let r = parse_line(&with).unwrap();
        let LogRecord::Query(q) = &r else { panic!() };
        assert_eq!(q.edns, Some(EdnsInfo { udp: 1232, pad: true }));
        assert_eq!(q.upstream.as_ref().unwrap().cause.as_deref(), Some("timeout"));
        let back = serde_json::to_string(&r).unwrap();
        assert_eq!(parse_line(&back).unwrap(), r);
        // Left out when absent or false.
        let plain = serde_json::to_string(&EdnsInfo { udp: 512, pad: false }).unwrap();
        assert_eq!(plain, r#"{"udp":512}"#);
        let q = parse_line(&line).unwrap();
        assert!(!serde_json::to_string(&q).unwrap().contains("edns"));
    }

    /// `selected` (UI need A-4) is optional: a record without it, or with a value this release
    /// doesn't know, still parses (as `None`), and each value round-trips.
    #[test]
    fn selected_is_optional_and_round_trips() {
        let line = EXAMPLE.replace('\n', "");
        let LogRecord::Query(q) = parse_line(&line).unwrap() else {
            panic!()
        };
        assert_eq!(q.selected, None);
        assert!(!serde_json::to_string(&q).unwrap().contains("selected"));
        for s in Selected::ALL {
            let with = line.replace(
                r#""profile":"kids","#,
                &format!(r#""profile":"kids","selected":"{}","#, s.as_str()),
            );
            let r = parse_line(&with).unwrap();
            let LogRecord::Query(q) = &r else { panic!() };
            assert_eq!(q.selected, Some(s));
            assert_eq!(Selected::parse(s.as_str()), Some(s));
            let back = serde_json::to_string(&r).unwrap();
            assert_eq!(parse_line(&back).unwrap(), r);
        }
        for odd in [r#""later_way""#, "7", "null"] {
            let with = line.replace(
                r#""profile":"kids","#,
                &format!(r#""profile":"kids","selected":{odd},"#),
            );
            let LogRecord::Query(q) = parse_line(&with).unwrap() else {
                panic!()
            };
            assert_eq!(q.selected, None, "{odd}");
        }
    }

    /// `upstream.cause` is bounded: an over-long or odd value, or a non-string, reads as
    /// `None` and the record still parses (README §2 Untrusted input; CC11).
    #[test]
    fn cause_is_a_bounded_token() {
        let line = EXAMPLE.replace('\n', "");
        let with = |cause: &str| {
            let l = line.replace(
                r#""upstream":null"#,
                &format!(r#""upstream":{{"group":"g","stale":true,"cause":{cause}}}"#),
            );
            let LogRecord::Query(q) = parse_line(&l).unwrap() else {
                panic!()
            };
            q.upstream.unwrap().cause
        };
        assert_eq!(with(r#""timeout""#).as_deref(), Some("timeout"));
        assert_eq!(with(r#""future-cause_2""#).as_deref(), Some("future-cause_2"));
        let long = format!("\"{}\"", "a".repeat(MAX_CAUSE + 1));
        assert_eq!(with(&long), None);
        assert_eq!(
            with(&format!("\"{}\"", "a".repeat(MAX_CAUSE))).map(|c| c.len()),
            Some(MAX_CAUSE)
        );
        for bad in [
            r#""a b""#,
            r#""Timeout""#,
            r#""""#,
            "17",
            "null",
            r#"["x"]"#,
            r#""cause=x\n""#,
        ] {
            assert_eq!(with(bad), None, "{bad}");
        }
    }

    /// The shared predicates (core.md §7): allowed at step 3 or later, and real answers.
    #[test]
    fn allowed_late_and_real_answers() {
        use Decision::*;
        assert!(allowed_late(Allow, None));
        assert!(allowed_late(Allow, Some((6, MatchKind::Exact))));
        assert!(allowed_late(Allow, Some((3, MatchKind::Subs))));
        assert!(!allowed_late(Allow, Some((0, MatchKind::Forward))));
        assert!(!allowed_late(Allow, Some((0, MatchKind::Local))));
        assert!(!allowed_late(Allow, Some((1, MatchKind::TempAllow))));
        assert!(!allowed_late(Allow, Some((2, MatchKind::Exact))));
        assert!(!allowed_late(Block, Some((3, MatchKind::Exact))));
        assert!(!allowed_late(Rewrite, None));
        assert!(real_answer(Allow, None, true, false));
        assert!(!real_answer(Allow, None, false, true));
        assert!(
            !real_answer(Rewrite, None, true, false),
            "a rewrite to an rcode only"
        );
        assert!(real_answer(Rewrite, None, true, true));
        for d in [Block, Refused, Servfail] {
            assert!(!real_answer(d, None, true, true));
        }
        assert!(
            !real_answer(Allow, Some((0, MatchKind::Forward)), true, true),
            "a forward zone's"
        );
        assert!(
            !real_answer(Allow, Some((0, MatchKind::Local)), true, true),
            "a managed name the edge answered"
        );
        // On a record: records are its response or any preview.
        let LogRecord::Query(mut q) = parse_line(&EXAMPLE.replace('\n', "")).unwrap() else {
            panic!()
        };
        q.decision = Rewrite;
        q.answers.clear();
        assert!(!q.real_answer());
        q.cname = vec!["x.example".into()];
        assert!(q.real_answer());
        q.decision = Allow;
        q.reason = None;
        assert!(q.allowed_late());
        // A check record without flags is short.
        let c = CheckRecord {
            h: RecordHeader {
                ts: Timestamp::UNIX_EPOCH,
                boot: "b".into(),
                seq: 1,
            },
            profile: "p".into(),
            qname: "n.example".into(),
            qtype: "A".into(),
            late: false,
            answer: false,
        };
        let line = serde_json::to_string(&LogRecord::Check(c.clone())).unwrap();
        assert!(!line.contains("late") && !line.contains("answer"), "{line}");
        assert_eq!(parse_line(&line).unwrap(), LogRecord::Check(c));
    }

    #[test]
    fn moving_cold_shard() {
        let v: Versions = serde_json::from_str(
            r#"{"config":"c","bundles":{"b":{"head":"h2","shards":{},"cold_shards":{"3":["h1","h2"],"4":"h2"},"ip_shards":{},"segments":{}}}}"#,
        )
        .unwrap();
        let BundleVersion::Parts(p) = &v.bundles["b"] else {
            panic!()
        };
        assert!(matches!(p.cold_shards["3"], ColdShardVersion::Moving(_)));
        assert!(matches!(p.cold_shards["4"], ColdShardVersion::One(_)));
    }

    /// Snapshot ids (`attempt_id`, `publication_id`), `temp_allowed`, and activation boundary
    /// events (#153 §4) are optional on the wire and round-trip cleanly.
    #[test]
    fn transition_fields_and_boundary_events() {
        let line = EXAMPLE.replace('\n', "");
        let LogRecord::Query(q) = parse_line(&line).unwrap() else {
            panic!()
        };
        assert_eq!(q.attempt_id, None);
        assert_eq!(q.publication_id, None);
        assert!(!q.temp_allowed);
        let serialized = serde_json::to_string(&LogRecord::Query(q)).unwrap();
        assert!(!serialized.contains("attempt_id"));
        assert!(!serialized.contains("publication_id"));
        assert!(!serialized.contains("temp_allowed"));
        assert!(!serialized.contains("ttl_cap"));

        let with = line.replace(
            r#""upstream":null"#,
            r#""attempt_id":"a1b2c3d4e5f60708","publication_id":42,"temp_allowed":true,"ttl_cap":90,"upstream":null"#,
        );
        let r = parse_line(&with).unwrap();
        let LogRecord::Query(q) = &r else { panic!() };
        assert_eq!(q.attempt_id.as_deref(), Some("a1b2c3d4e5f60708"));
        assert_eq!(q.publication_id, Some(42));
        assert!(q.temp_allowed);
        assert_eq!(q.ttl_cap, Some(90));
        let back = serde_json::to_string(&r).unwrap();
        assert_eq!(parse_line(&back).unwrap(), r);

        for ev in [
            r#"{"t":"event","ts":"2026-11-13T10:22:01.000000Z","boot":"7f3a91","seq":100,"kind":"activation_started","attempt_id":"a1b2c3d4e5f60708","previous_object":"1111111111111111","target_object":"2222222222222222","seq_start":100}"#,
            r#"{"t":"event","ts":"2026-11-13T10:22:02.000000Z","boot":"7f3a91","seq":120,"kind":"activation_completed","attempt_id":"a1b2c3d4e5f60708","previous_object":"1111111111111111","target_object":"2222222222222222","seq_start":100,"seq_end":120}"#,
            r#"{"t":"event","ts":"2026-11-13T10:22:02.000000Z","boot":"7f3a91","seq":121,"kind":"activation_reverted","attempt_id":"a1b2c3d4e5f60708","previous_object":"1111111111111111","target_object":"2222222222222222","seq_start":100,"seq_end":121}"#,
        ] {
            let parsed = parse_line(ev).unwrap();
            let LogRecord::Event(e) = &parsed else {
                panic!("not event: {ev}");
            };
            assert!(
                matches!(
                    e.kind.as_str(),
                    event_kind::ACTIVATION_STARTED
                        | event_kind::ACTIVATION_COMPLETED
                        | event_kind::ACTIVATION_REVERTED
                ),
                "{}",
                e.kind
            );
            let back = serde_json::to_string(&parsed).unwrap();
            assert_eq!(parse_line(&back).unwrap(), parsed);
        }
    }
}
