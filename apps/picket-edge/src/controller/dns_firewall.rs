//! Managed UniFi Zone-Based Firewall policies blocking non-Picket DNS, DoT, DoQ, and DoH.
//!
//! Armed automatically once the edge connects to a UniFi controller and holds Core's write
//! authority (fail-closed, even before any network has a DNS profile assigned). For every firewall
//! zone except `Gateway` and `External` (including `Internal`, `Vpn`, `Dmz`, `Hotspot`, and custom
//! zones), reconciles three `REJECT`, `IPV4_AND_IPV6`, `loggingEnabled: true` policies via UniFi
//! Network Integration API v1:
//!
//! 1. **Gateway `:53` (`<Zone> → Gateway`):** TCP/UDP port `53` only. Local `picket-edge`
//!    forwarding to `dnsmasq` stays on `lo` and bypasses zone chains; gateway DoT (`:853`) and DoH
//!    (`:9853`) listeners remain reachable.
//! 2. **External `:53, :853` (`<Zone> → External`):** TCP/UDP ports `53` and `853` (deterministic
//!    plain DNS, DoT, and DoQ block without depending on DPI).
//! 3. **External DPI DoH/DoT (`<Zone> → External`):** DPI `APPLICATION` filter matching `"DNS over
//!    HTTPS (DoH)"` and `"DNS over TLS"` (resolved dynamically by name from
//!    `/integration/v1/dpi/applications`, all protocols and all connection states so DPI inspects
//!    TLS ClientHello/SNI).
//!
//! In each zone with a network Picket redirects it also keeps one `ALLOW` policy to `Gateway`, for
//! those networks and the ports their redirects go to ([`super::dns_allow`]).
//!
//! Ordering preserves administrator `ALLOW` policies placed ahead of Picket's rules (and ahead of
//! any zone-wide or per-network `Block All` catch-all) while keeping Picket's policies in
//! `beforeSystemDefined` and above any enabled catch-all block so `Enforce` mode's `PURE_MODULES`
//! layout stays intact.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use http::{Method, StatusCode};
use serde_json::{Value, json};

use picket_api::unifi::{ControllerError, is_object_id};
use picket_unifi::api::{
    DpiApplication, FirewallIpProtocolScope, FirewallPolicy, FirewallPolicyAction, FirewallPolicyEndpoint,
    FirewallPolicyOrdering, FirewallPolicyOrderingEnvelope, FirewallPolicyRequest, FirewallZone,
    IntegrationPage, IntegrationSite, Legacy, SiteSetting, WNetwork, dpi_applications_path,
    firewall_policies_page_path, firewall_policies_path, firewall_policy_ordering_path, firewall_zones_path,
    integration_sites_path, networks_path, settings_path,
};
use picket_unifi::ledger::{
    LiveResource, MAX_UNIFI_UI_NAME_LEN, ManagedOwner, ResourceKind, TrackedResource, UntrackedResource,
    find_untracked_resources,
};

use super::client::{ControllerClient, MAX_SMALL, code, decode, error};
use super::dns_allow::{self, Blocked, Redirects, Source, ZoneRedirects};
use super::nat::UNLISTED_S;
use super::read::{MAX_META_BYTES, legacy_list};

/// DPI application display name for DNS over HTTPS in UniFi Network.
pub const DPI_APP_DOH: &str = "DNS over HTTPS (DoH)";
/// DPI application display name for DNS over TLS in UniFi Network.
pub const DPI_APP_DOT: &str = "DNS over TLS";
/// Prefix written into each managed firewall policy's description alongside its `[marker]`.
pub const POLICY_DESC_PREFIX: &str = "PicketEdge:DNSFW";

const PAGE_LIMIT: usize = 200;
const MAX_PAGES: usize = 64;
const MAX_SITES: usize = 256;
const MAX_ZONES: usize = 512;
const MAX_POLICIES: usize = 4096;
const MAX_DPI_APPS: usize = 16_384;

/// Write-authority gate checked immediately before each mutating request.
#[async_trait]
pub trait Gate: Send + Sync {
    async fn may_write(&self) -> Result<(), ControllerError>;
    /// As [`super::nat::Store::still_open`].
    fn still_open(&self) -> Result<(), ControllerError>;
}

/// Which of the managed DNS policies a tracked entry represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyKind {
    GatewayDns,
    ExternalDns,
    ExternalDpiDns,
    /// Lets the DNS of redirected networks reach the edge's port; the others block.
    RedirectDns,
}

impl PolicyKind {
    const ALL: [Self; 4] = [
        Self::GatewayDns,
        Self::ExternalDns,
        Self::ExternalDpiDns,
        Self::RedirectDns,
    ];

    pub const fn tag(self) -> &'static str {
        match self {
            Self::GatewayDns => "gw",
            Self::ExternalDns => "ext",
            Self::ExternalDpiDns => "app",
            Self::RedirectDns => "redirect4",
        }
    }

    const fn name_tag(self) -> &'static str {
        match self {
            Self::GatewayDns => "DNS-GW",
            Self::ExternalDns => "DNS-Ext",
            Self::ExternalDpiDns => "DNS-App",
            Self::RedirectDns => "DNS-Allow4",
        }
    }

    pub fn logical_key(self, zone_id: &str) -> String {
        match self {
            Self::GatewayDns => format!("dns_fw:gateway_dns:{zone_id}"),
            Self::ExternalDns => format!("dns_fw:external_dns:{zone_id}"),
            Self::ExternalDpiDns => format!("dns_fw:external_dpi_dns:{zone_id}"),
            Self::RedirectDns => format!("dns_fw:redirect_dns_ipv4:{zone_id}"),
        }
    }

    pub fn marker(self, zone_id: &str) -> String {
        format!("{}:{zone_id}", self.tag())
    }

    pub fn description(self, zone_id: &str) -> String {
        format!("{POLICY_DESC_PREFIX}[{}]", self.marker(zone_id))
    }
}

/// Builds a deterministic policy name under `PicketEdge:` fitting UniFi's 32-character UI limit.
pub fn policy_name(kind: PolicyKind, zone_name: &str, zone_id: &str) -> String {
    let prefix = format!("{}{}:", ManagedOwner::Edge.prefix(), kind.name_tag());
    let budget = MAX_UNIFI_UI_NAME_LEN.saturating_sub(prefix.chars().count());
    let cleaned: String = zone_name
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned();
    let label = if cleaned.is_empty() {
        "Zone"
    } else {
        cleaned.as_str()
    };
    if label.chars().count() <= budget {
        return format!("{prefix}{label}");
    }
    let hash = blake3::hash(zone_id.as_bytes());
    let suffix = format!("{:02x}{:02x}", hash.as_bytes()[0], hash.as_bytes()[1]);
    let head_len = budget.saturating_sub(suffix.len() + 1);
    let head: String = label.chars().take(head_len).collect();
    let head = head.trim_end();
    format!("{prefix}{head}-{suffix}")
}

/// Returns `true` when `live` still carries both Picket's `PicketEdge:` name prefix and the
/// exact `[marker]` ownership tag in its description.
pub fn is_owned_live(live: &FirewallPolicy, marker: &str) -> bool {
    ManagedOwner::Edge.matches_name(&live.name) && live.description.contains(&format!("[{marker}]"))
}

/// The policies in `live` that [`is_owned_live`] says are Picket's with `marker`.
pub(super) fn with_marker<'a>(
    live: impl IntoIterator<Item = &'a FirewallPolicy>,
    marker: &str,
) -> Vec<&'a FirewallPolicy> {
    live.into_iter()
        .filter(|p| !p.metadata.is_system_defined() && is_owned_live(p, marker))
        .collect()
}

/// Whether `entry` is a policy that lets redirected DNS through.
pub fn is_redirect_policy(entry: &TrackedResource) -> bool {
    entry.logical_key.starts_with("dns_fw:redirect_dns_")
}

/// The zone of a policy that lets redirected DNS through.
fn redirect_zone(entry: &TrackedResource) -> Option<&str> {
    entry
        .logical_key
        .strip_prefix(&PolicyKind::RedirectDns.logical_key(""))
}

/// What the key of a policy starts with that UniFi said it deleted, before the key that it had: it is none of the
/// policies a zone has, so another can take its place at once. It is on record until UniFi has left it out as long
/// as any other ([`still_recorded`]), and deleted again if it is listed.
pub(super) const DELETED: &str = "dns_fw:deleted:";

/// Gives the policies that UniFi lists though it said it deleted them their keys back, where no other has the
/// key by now.
fn restore_listed(tracked: &mut [TrackedResource], live: &BTreeMap<String, FirewallPolicy>) {
    for i in 0..tracked.len() {
        let entry = tracked.get(i).filter(|t| live.contains_key(&t.unifi_id));
        let Some(key) = entry.and_then(|t| t.logical_key.strip_prefix(DELETED)) else {
            continue;
        };
        let key = key.to_owned();
        if !tracked.iter().any(|t| t.logical_key == key)
            && let Some(t) = tracked.get_mut(i)
        {
            t.logical_key = key;
        }
    }
}

/// Whether `live` still has the marks that make it Picket's. Asked anew in every pass: an administrator takes
/// a policy over by removing one, but a single reply may also lack them.
pub(super) fn entry_is_owned(entry: &TrackedResource, live: &FirewallPolicy) -> bool {
    entry.marker.as_deref().map_or_else(
        || ManagedOwner::Edge.matches_name(&live.name),
        |m| is_owned_live(live, m),
    )
}

#[derive(Clone, Debug)]
struct DesiredPolicy {
    kind: PolicyKind,
    logical_key: String,
    marker: String,
    src_zone_id: String,
    dst_zone_id: String,
    request: FirewallPolicyRequest,
    expected_ports: Option<BTreeSet<u16>>,
    expected_dpi_apps: Option<BTreeSet<u64>>,
    /// The only traffic it applies to; all of the zone's without it.
    expected_source: Option<Source>,
}

impl DesiredPolicy {
    fn gateway_dns(zone: &FirewallZone, gateway_zone_id: &str) -> Self {
        let kind = PolicyKind::GatewayDns;
        let ports = [53u16];
        Self {
            kind,
            logical_key: kind.logical_key(&zone.id),
            marker: kind.marker(&zone.id),
            src_zone_id: zone.id.clone(),
            dst_zone_id: gateway_zone_id.to_owned(),
            request: port_policy_request(
                policy_name(kind, &zone.name, &zone.id),
                kind.description(&zone.id),
                &zone.id,
                gateway_zone_id,
                &ports,
            ),
            expected_ports: Some(ports.into_iter().collect()),
            expected_dpi_apps: None,
            expected_source: None,
        }
    }

    fn external_dns(zone: &FirewallZone, external_zone_id: &str) -> Self {
        let kind = PolicyKind::ExternalDns;
        let ports = [53u16, 853u16];
        Self {
            kind,
            logical_key: kind.logical_key(&zone.id),
            marker: kind.marker(&zone.id),
            src_zone_id: zone.id.clone(),
            dst_zone_id: external_zone_id.to_owned(),
            request: port_policy_request(
                policy_name(kind, &zone.name, &zone.id),
                kind.description(&zone.id),
                &zone.id,
                external_zone_id,
                &ports,
            ),
            expected_ports: Some(ports.into_iter().collect()),
            expected_dpi_apps: None,
            expected_source: None,
        }
    }

    fn external_dpi_dns(zone: &FirewallZone, external_zone_id: &str, app_ids: &[u64]) -> Self {
        let kind = PolicyKind::ExternalDpiDns;
        Self {
            kind,
            logical_key: kind.logical_key(&zone.id),
            marker: kind.marker(&zone.id),
            src_zone_id: zone.id.clone(),
            dst_zone_id: external_zone_id.to_owned(),
            request: FirewallPolicyRequest {
                enabled: true,
                name: policy_name(kind, &zone.name, &zone.id),
                description: kind.description(&zone.id),
                action: FirewallPolicyAction {
                    kind: "REJECT".into(),
                    allow_return_traffic: None,
                },
                source: FirewallPolicyEndpoint {
                    zone_id: zone.id.clone(),
                    traffic_filter: None,
                    other: BTreeMap::new(),
                },
                destination: FirewallPolicyEndpoint {
                    zone_id: external_zone_id.to_owned(),
                    traffic_filter: Some(json!({
                        "type": "APPLICATION",
                        "applicationFilter": {
                            "applicationIds": app_ids,
                        },
                    })),
                    other: BTreeMap::new(),
                },
                ip_protocol_scope: FirewallIpProtocolScope {
                    ip_version: "IPV4_AND_IPV6".into(),
                    protocol_filter: None,
                    other: BTreeMap::new(),
                },
                logging_enabled: true,
            },
            expected_ports: None,
            expected_dpi_apps: Some(app_ids.iter().copied().collect()),
            expected_source: None,
        }
    }

    /// `None` while there is nothing to name as its source.
    fn redirect_dns(z: &ZoneRedirects, gateway_zone_id: &str, own: Option<&FirewallPolicy>) -> Option<Self> {
        let kind = PolicyKind::RedirectDns;
        let zone = &z.zone;
        let ports: Vec<u16> = z.ports.iter().copied().collect();
        let own = own.and_then(|p| Source::of(p.source.traffic_filter.as_ref()?));
        let source = z.source(own);
        if matches!(&source, Source::Ranges(ranges) if ranges.is_empty()) {
            return None;
        }
        let mut request = port_policy_request(
            policy_name(kind, &zone.name, &zone.id),
            kind.description(&zone.id),
            &zone.id,
            gateway_zone_id,
            &ports,
        );
        request.action = FirewallPolicyAction {
            kind: "ALLOW".into(),
            // UniFi refuses `true` towards the gateway, whose replies it always allows.
            allow_return_traffic: Some(false),
        };
        request.source.traffic_filter = Some(source.filter());
        request.ip_protocol_scope.ip_version = "IPV4".into();
        // Every query would be logged.
        request.logging_enabled = false;
        Some(Self {
            kind,
            logical_key: kind.logical_key(&zone.id),
            marker: kind.marker(&zone.id),
            src_zone_id: zone.id.clone(),
            dst_zone_id: gateway_zone_id.to_owned(),
            request,
            expected_ports: Some(z.ports.clone()),
            expected_dpi_apps: None,
            expected_source: Some(source),
        })
    }
}

fn port_policy_request(
    name: String,
    description: String,
    src_zone_id: &str,
    dst_zone_id: &str,
    ports: &[u16],
) -> FirewallPolicyRequest {
    let items: Vec<Value> = ports
        .iter()
        .map(|p| json!({"type": "PORT_NUMBER", "value": p}))
        .collect();
    FirewallPolicyRequest {
        enabled: true,
        name,
        description,
        action: FirewallPolicyAction {
            kind: "REJECT".into(),
            allow_return_traffic: None,
        },
        source: FirewallPolicyEndpoint {
            zone_id: src_zone_id.to_owned(),
            traffic_filter: None,
            other: BTreeMap::new(),
        },
        destination: FirewallPolicyEndpoint {
            zone_id: dst_zone_id.to_owned(),
            traffic_filter: Some(json!({
                "type": "PORT",
                "portFilter": {
                    "type": "PORTS",
                    "matchOpposite": false,
                    "items": items,
                },
            })),
            other: BTreeMap::new(),
        },
        ip_protocol_scope: FirewallIpProtocolScope {
            ip_version: "IPV4_AND_IPV6".into(),
            protocol_filter: Some(json!({
                "type": "PRESET",
                "preset": {"name": "TCP_UDP"},
            })),
            other: BTreeMap::new(),
        },
        logging_enabled: true,
    }
}

fn field_eq_ci(v: &Value, expected: &str) -> bool {
    v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(expected))
}

/// The first field in use in `live` that `want` doesn't have, at any depth: what else a filter
/// matches by may narrow the rule, whether Picket knows the field or not. A controller lists fields
/// it doesn't use as `null`, `false` or empty.
pub(super) fn added_field(live: &Value, want: &Value) -> Option<String> {
    match (live, want) {
        (Value::Object(live), Value::Object(want)) => live.iter().find_map(|(k, v)| match want.get(k) {
            Some(want) => added_field(v, want),
            None => in_use(v).then(|| k.clone()),
        }),
        (Value::Array(live), Value::Array(want)) => {
            let want = want.first()?;
            live.iter().find_map(|v| added_field(v, want))
        }
        _ => None,
    }
}

fn in_use(v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(false) => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => o.values().any(in_use),
        Value::Bool(true) | Value::Number(_) => true,
    }
}

/// The fields in use in `live` that Picket doesn't know, by name.
fn unknown_fields(live: &FirewallPolicy) -> impl Iterator<Item = (&String, &Value)> {
    [
        &live.other,
        &live.source.other,
        &live.destination.other,
        &live.ip_protocol_scope.other,
    ]
    .into_iter()
    .flatten()
    .filter(|(_, v)| in_use(v))
}

/// The first field in use in `live` that narrows the policy and that `want` doesn't have. What
/// [`unknown_fields`] finds doesn't count: a later version of UniFi may add a field and set it in every
/// policy.
fn added_policy_field(live: &FirewallPolicy, want: &FirewallPolicyRequest) -> Option<String> {
    let schedule = live.schedule.as_ref();
    let filters = [
        (
            "trafficFilter",
            &live.source.traffic_filter,
            &want.source.traffic_filter,
        ),
        (
            "trafficFilter",
            &live.destination.traffic_filter,
            &want.destination.traffic_filter,
        ),
        (
            "protocolFilter",
            &live.ip_protocol_scope.protocol_filter,
            &want.ip_protocol_scope.protocol_filter,
        ),
        ("connectionStateFilter", &live.connection_state_filter, &None),
        ("ipsecFilter", &live.ipsec_filter, &None),
        (
            "schedule",
            &schedule.filter(|s| !field_eq_ci(&s["mode"], "ALWAYS")).cloned(),
            &None,
        ),
    ];
    filters.into_iter().find_map(|(name, live, want)| {
        let live = live.as_ref()?;
        match want {
            Some(want) => added_field(live, want),
            None => in_use(live).then(|| name.to_owned()),
        }
    })
}

fn port_filter_matches(live: &FirewallPolicy, want_ports: &BTreeSet<u16>) -> bool {
    let Some(proto) = live.ip_protocol_scope.protocol_filter.as_ref() else {
        return false;
    };
    if !field_eq_ci(&proto["type"], "PRESET") || !field_eq_ci(&proto["preset"]["name"], "TCP_UDP") {
        return false;
    }
    let Some(tf) = live.destination.traffic_filter.as_ref() else {
        return false;
    };
    let pf = &tf["portFilter"];
    if !field_eq_ci(&tf["type"], "PORT")
        || !field_eq_ci(&pf["type"], "PORTS")
        || pf["matchOpposite"].as_bool().unwrap_or(false)
    {
        return false;
    }
    let Some(items) = pf["items"].as_array() else {
        return false;
    };
    let mut live_ports = BTreeSet::new();
    for item in items {
        let Some(port) = item["value"].as_u64().and_then(|v| u16::try_from(v).ok()) else {
            return false;
        };
        if !field_eq_ci(&item["type"], "PORT_NUMBER") {
            return false;
        }
        live_ports.insert(port);
    }
    &live_ports == want_ports
}

fn dpi_filter_matches(live: &FirewallPolicy, want_apps: &BTreeSet<u64>) -> bool {
    let Some(tf) = live.destination.traffic_filter.as_ref() else {
        return false;
    };
    if !field_eq_ci(&tf["type"], "APPLICATION") {
        return false;
    }
    let Some(ids) = tf["applicationFilter"]["applicationIds"].as_array() else {
        return false;
    };
    let mut live_apps = BTreeSet::new();
    for id in ids {
        let Some(n) = id.as_u64() else {
            return false;
        };
        live_apps.insert(n);
    }
    &live_apps == want_apps
}

fn source_matches(live: &FirewallPolicy, want: Option<&Source>) -> bool {
    let live = live.source.traffic_filter.as_ref().filter(|v| !v.is_null());
    match (live, want) {
        (Some(live), Some(want)) => Source::of(live).as_ref() == Some(want),
        (live, want) => live.is_none() && want.is_none(),
    }
}

/// Checks whether a live UniFi firewall policy semantically matches `want` so steady-state
/// passes perform zero writes regardless of benign controller JSON normalization.
fn policy_matches_desired(live: &FirewallPolicy, want: &DesiredPolicy) -> bool {
    let core_ok = live.enabled
        && live.name == want.request.name
        && live.description == want.request.description
        && live.logging_enabled == want.request.logging_enabled
        && live.action.kind.eq_ignore_ascii_case(&want.request.action.kind)
        && live.source.zone_id == want.src_zone_id
        && source_matches(live, want.expected_source.as_ref())
        && live.destination.zone_id == want.dst_zone_id
        && live
            .ip_protocol_scope
            .ip_version
            .eq_ignore_ascii_case(&want.request.ip_protocol_scope.ip_version)
        && added_policy_field(live, &want.request).is_none();
    if !core_ok {
        return false;
    }
    if let Some(want_ports) = &want.expected_ports
        && !port_filter_matches(live, want_ports)
    {
        return false;
    }
    if let Some(want_apps) = &want.expected_dpi_apps
        && !dpi_filter_matches(live, want_apps)
    {
        return false;
    }
    true
}

/// Whether `p` is an enabled zone-wide or per-network catch-all deny (`Block All`): [`denies_all`] with
/// a source that is unconstrained or names networks or VPNs (not a single host/MAC).
fn is_broad_deny(p: &FirewallPolicy) -> bool {
    let source = p.source.traffic_filter.as_ref().filter(|v| !v.is_null());
    let kinds = ["NETWORK", "VPN_SERVER", "SITE_TO_SITE_VPN_TUNNEL"];
    denies_all(p) && source.is_none_or(|s| kinds.iter().any(|k| field_eq_ci(&s["type"], k)))
}

/// Whether `p` denies all that its source sends: `enabled`, `BLOCK`/`REJECT`, all connection states, no
/// destination traffic filter and no protocol filter.
fn denies_all(p: &FirewallPolicy) -> bool {
    if !p.enabled {
        return false;
    }
    if !(p.action.kind.eq_ignore_ascii_case("BLOCK") || p.action.kind.eq_ignore_ascii_case("REJECT")) {
        return false;
    }
    if p.destination
        .traffic_filter
        .as_ref()
        .is_some_and(|v| !v.is_null())
    {
        return false;
    }
    if p.ip_protocol_scope
        .protocol_filter
        .as_ref()
        .is_some_and(|v| !v.is_null())
    {
        return false;
    }
    if p.connection_state_filter
        .as_ref()
        .is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
    {
        return false;
    }
    true
}

/// Computes the desired `(beforeSystemDefined, afterSystemDefined)` policy ordering for a single
/// `(src_zone, dst_zone)` pair, returning `Ok(None)` when the live ordering already satisfies all
/// invariants (zero writes in steady state), or `Err` if any owned policy in `managed_ids` is
/// absent from the controller's ordering lists.
///
/// Invariants:
/// - Every owned Picket policy ID in `managed_ids` sits in `beforeSystemDefined`.
/// - Every owned Picket policy ID sits ahead of the first non-Picket enabled broad deny policy in
///   `beforeSystemDefined` (so `Block All` remains the catch-all and `dpi32` rules never enter
///   `Enforce` mode's `guards`).
/// - Administrator `ALLOW` policies placed ahead of any broad deny stay ahead of Picket's policies
///   so admin DoH/DoT bypass rules continue to work.
pub fn plan_ordering(
    current: &FirewallPolicyOrdering,
    managed_ids: &[String],
    policies_by_id: &BTreeMap<String, &FirewallPolicy>,
) -> Result<Option<FirewallPolicyOrdering>, ControllerError> {
    plan_ordering_above(current, managed_ids, policies_by_id, &is_broad_deny)
}

/// [`plan_ordering`] for a zone's policies towards one other: `blocks`, then each of `allows` above
/// the broad denies that match its networks. One for other networks says nothing about where it
/// goes: moving above it could pass an administrator's own block of the port. The second value is
/// whether `blocks` move.
fn plan_pair(
    current: &FirewallPolicyOrdering,
    blocks: &[String],
    allows: &[(String, &ZoneRedirects)],
    policies: &BTreeMap<String, &FirewallPolicy>,
) -> Result<(Option<FirewallPolicyOrdering>, bool), ControllerError> {
    let mut planned = plan_ordering(current, blocks, policies)?;
    let blocks_move = planned.is_some();
    for (id, z) in allows {
        let deny = |p: &FirewallPolicy| denies_all(p) && dns_allow::touches(p, z);
        let base = planned.as_ref().unwrap_or(current);
        if let Some(next) = plan_ordering_above(base, std::slice::from_ref(id), policies, &deny)? {
            planned = Some(next);
        }
    }
    Ok((planned, blocks_move))
}

fn plan_ordering_above(
    current: &FirewallPolicyOrdering,
    managed_ids: &[String],
    policies_by_id: &BTreeMap<String, &FirewallPolicy>,
    is_deny: &dyn Fn(&FirewallPolicy) -> bool,
) -> Result<Option<FirewallPolicyOrdering>, ControllerError> {
    if managed_ids.is_empty() {
        return Ok(None);
    }
    let in_current: BTreeSet<&str> = current
        .before_system_defined
        .iter()
        .chain(current.after_system_defined.iter())
        .map(String::as_str)
        .collect();
    if let Some(missing) = managed_ids.iter().find(|id| !in_current.contains(id.as_str())) {
        return Err(ControllerError::new(
            code::INCOMPATIBLE,
            format!(
                "owned firewall policy {} is missing from controller ordering list",
                crate::diag::cap(missing)
            ),
        ));
    }
    let managed_set: BTreeSet<&str> = managed_ids.iter().map(String::as_str).collect();

    let first_broad_deny = current.before_system_defined.iter().position(|id| {
        !managed_set.contains(id.as_str()) && policies_by_id.get(id).is_some_and(|p| is_deny(p))
    });

    let mut misplaced: BTreeSet<&str> = BTreeSet::new();
    for id in &current.after_system_defined {
        if managed_set.contains(id.as_str()) {
            misplaced.insert(id.as_str());
        }
    }
    if let Some(deny_idx) = first_broad_deny {
        for (idx, id) in current.before_system_defined.iter().enumerate() {
            if idx > deny_idx && managed_set.contains(id.as_str()) {
                misplaced.insert(id.as_str());
            }
        }
    }
    if misplaced.is_empty() {
        return Ok(None);
    }

    let mut new_before: Vec<String> = current
        .before_system_defined
        .iter()
        .filter(|id| !misplaced.contains(id.as_str()))
        .cloned()
        .collect();
    let new_after: Vec<String> = current
        .after_system_defined
        .iter()
        .filter(|id| !misplaced.contains(id.as_str()))
        .cloned()
        .collect();

    let insert_at = new_before
        .iter()
        .position(|id| {
            !managed_set.contains(id.as_str()) && policies_by_id.get(id).is_some_and(|p| is_deny(p))
        })
        .unwrap_or(new_before.len());

    let to_insert: Vec<String> = managed_ids
        .iter()
        .filter(|id| misplaced.contains(id.as_str()))
        .cloned()
        .collect();
    new_before.splice(insert_at..insert_at, to_insert);

    Ok(Some(FirewallPolicyOrdering {
        before_system_defined: new_before,
        after_system_defined: new_after,
    }))
}

/// Fetches every page of an Integration API v1 list endpoint, whole or nothing.
///
/// Returns `Ok(None)` when the first page responds `404` (endpoint not available on this
/// controller).
pub async fn fetch_all_pages<T: serde::de::DeserializeOwned>(
    client: &ControllerClient,
    path_for: impl Fn(usize, usize) -> String,
    max_items: usize,
) -> Result<Option<Vec<T>>, ControllerError> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    for _ in 0..MAX_PAGES {
        let path = path_for(offset, PAGE_LIMIT);
        let reply = client.call(Method::GET, &path, None, MAX_META_BYTES).await?;
        if reply.status == StatusCode::NOT_FOUND && offset == 0 {
            return Ok(None);
        }
        let page: IntegrationPage<T> = decode(&path, &reply)?;
        page.check(&path, offset).map_err(error)?;
        if page.total_count > max_items {
            return Err(ControllerError::new(
                code::TRUNCATED,
                format!(
                    "{}: {} entries exceed bound {max_items}",
                    super::client::endpoint(&path),
                    page.total_count
                ),
            ));
        }
        let received = page.data.len();
        out.extend(page.data);
        if out.len() >= page.total_count {
            return Ok(Some(out));
        }
        if received == 0 {
            return Err(ControllerError::new(
                code::TRUNCATED,
                format!(
                    "{}: stopped at {} of {} entries",
                    super::client::endpoint(&path),
                    out.len(),
                    page.total_count
                ),
            ));
        }
        offset = offset.saturating_add(received);
    }
    Err(ControllerError::new(
        code::TRUNCATED,
        format!("paginated read exceeded {MAX_PAGES} pages"),
    ))
}

/// Resolves the Integration API v1 UUID for `legacy_site_name` (exact `internalReference` match).
///
/// Returns `Ok(None)` when `/integration/v1/sites` returns `404`.
pub async fn resolve_integration_site_id(
    client: &ControllerClient,
    legacy_site_name: &str,
) -> Result<Option<String>, ControllerError> {
    let Some(sites) = fetch_all_pages::<IntegrationSite>(client, integration_sites_path, MAX_SITES).await?
    else {
        return Ok(None);
    };
    let matches: Vec<&IntegrationSite> = sites
        .iter()
        .filter(|s| s.internal_reference == legacy_site_name)
        .collect();
    let chosen = match matches.as_slice() {
        [one] => *one,
        [] => {
            return Err(ControllerError::new(
                code::NOT_FOUND,
                format!("no Integration API site matches site {legacy_site_name:?}"),
            ));
        }
        _ => {
            return Err(ControllerError::new(
                code::INCOMPATIBLE,
                format!("multiple Integration API sites match site {legacy_site_name:?}"),
            ));
        }
    };
    if !is_object_id(&chosen.id) {
        return Err(ControllerError::new(
            code::INCOMPATIBLE,
            "Integration API site has an invalid id",
        ));
    }
    Ok(Some(chosen.id.clone()))
}

/// Fetches all live firewall policies on `integration_site_id`, verifying valid unique IDs.
pub async fn list_firewall_policies(
    client: &ControllerClient,
    integration_site_id: &str,
) -> Result<Option<Vec<FirewallPolicy>>, ControllerError> {
    let Some(policies) = fetch_all_pages::<FirewallPolicy>(
        client,
        |offset, limit| firewall_policies_page_path(integration_site_id, offset, limit),
        MAX_POLICIES,
    )
    .await?
    else {
        return Ok(None);
    };
    let mut seen = BTreeSet::new();
    for (i, p) in policies.iter().enumerate() {
        if !is_object_id(&p.id) {
            return Err(ControllerError::new(
                code::INCOMPATIBLE,
                format!("firewall policy {i} has an invalid id"),
            ));
        }
        if !seen.insert(p.id.as_str()) {
            return Err(ControllerError::new(
                code::INCOMPATIBLE,
                format!("firewall policy {} is listed twice", crate::diag::cap(&p.id)),
            ));
        }
    }
    Ok(Some(policies))
}

/// Reads the site's `dpi` setting (`rest/setting`). Returns `None` when the setting could not be
/// read or decoded so the caller can preserve its last known warning state.
async fn check_dpi_disabled(client: &ControllerClient, legacy_site_name: &str) -> Option<bool> {
    let path = settings_path(legacy_site_name, None);
    let reply = match client.call(Method::GET, &path, None, MAX_META_BYTES).await {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(code = %e.code, "reading UniFi settings for DPI status: {}", e.detail);
            return None;
        }
    };
    let env = match decode::<Legacy<SiteSetting>>(&path, &reply) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(code = %e.code, "decoding UniFi settings for DPI status: {}", e.detail);
            return None;
        }
    };
    let settings = match env.ok(&path) {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(code = %e.code, "checking UniFi settings envelope for DPI status: {}", e.detail);
            return None;
        }
    };
    Some(
        settings
            .iter()
            .find(|s| s.key == "dpi")
            .is_some_and(|s| s.enabled == Some(false)),
    )
}

fn find_system_zone<'a>(zones: &'a [FirewallZone], name: &str) -> Option<&'a FirewallZone> {
    zones
        .iter()
        .find(|z| z.name.eq_ignore_ascii_case(name) && z.metadata.is_system_defined())
}

enum DpiLookup {
    /// Both required DPI DNS applications resolved.
    Complete(Vec<u64>),
    /// DPI catalogue lookup failed, returned 404, or omitted at least one required application.
    /// Existing Rule C policies are preserved untouched while Rules A & B still reconcile.
    Incomplete(ControllerError),
}

async fn resolve_dpi_dns_app_ids(client: &ControllerClient) -> DpiLookup {
    let apps = match fetch_all_pages::<DpiApplication>(client, dpi_applications_path, MAX_DPI_APPS).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            return DpiLookup::Incomplete(ControllerError::new(
                code::NOT_FOUND,
                "DPI applications endpoint returned 404; preserving existing DoH/DoT DPI policies",
            ));
        }
        Err(e) => return DpiLookup::Incomplete(e),
    };
    let mut doh = None;
    let mut dot = None;
    for app in apps {
        let name = app.name.trim();
        if name.eq_ignore_ascii_case(DPI_APP_DOH) {
            doh = Some(app.id);
        } else if name.eq_ignore_ascii_case(DPI_APP_DOT) {
            dot = Some(app.id);
        }
    }
    match (doh, dot) {
        (Some(a), Some(b)) => {
            let ids: BTreeSet<u64> = [a, b].into_iter().collect();
            DpiLookup::Complete(ids.into_iter().collect())
        }
        _ => {
            let mut missing = Vec::new();
            if doh.is_none() {
                missing.push(DPI_APP_DOH);
            }
            if dot.is_none() {
                missing.push(DPI_APP_DOT);
            }
            DpiLookup::Incomplete(ControllerError::new(
                code::NOT_FOUND,
                format!(
                    "missing UniFi DPI application(s) {}; preserving existing DoH/DoT DPI policies",
                    missing.join(", ")
                ),
            ))
        }
    }
}

/// Errors that abort remaining writes in the current pass (authority lost, auth failure, or
/// controller transport unavailable). Per-policy validation/conflict errors isolate cleanly so
/// remaining zones still receive protection.
fn is_pass_abort_error(e: &ControllerError) -> bool {
    matches!(
        e.code.as_str(),
        code::NOT_GRANTED
            | code::UNCONFIRMED
            | code::UNREACHABLE
            | code::TIMEOUT
            | code::NO_REPLY
            | code::UNAUTHORIZED
            | code::FORBIDDEN
            | code::TLS_UNTRUSTED
    )
}

fn encode_json<T: serde::Serialize>(what: &str, v: &T) -> Result<Value, ControllerError> {
    serde_json::to_value(v).map_err(|e| ControllerError::new(code::INVALID, format!("encode {what}: {e}")))
}

/// What Picket's writes didn't change, by the policy's `id`.
#[derive(Clone, Debug, Default)]
pub struct Stuck {
    /// The policies that a field still narrows: each as it was read back, and what was sent. While both stay
    /// the same, the write isn't repeated.
    narrowed: BTreeMap<String, (FirewallPolicy, FirewallPolicyRequest)>,
    /// The [`unknown_fields`] a write was tried for, with their values then.
    unknown: BTreeMap<String, BTreeMap<String, Value>>,
}

/// Since when the recorded policies have been missing from UniFi's lists.
#[derive(Clone, Debug, Default)]
pub struct Absent {
    /// Seconds since the machine started, now.
    pub boot: i64,
    /// By the policy's `id`, when a list first lacked it ([`Outcome::absent`] of the last pass that read them).
    pub since: BTreeMap<String, i64>,
}

/// Outcome of one managed DNS firewall policy reconciliation pass.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// Whether the live firewall policy list was read cleanly (safe to sync the ledger).
    pub read_ok: bool,
    /// Controller does not expose Integration API v1 zone-based firewall policies.
    pub unsupported: Option<String>,
    /// `Some(true)` if UniFi DPI is disabled in site settings, `Some(false)` if enabled/absent,
    /// or `None` if settings could not be read (caller preserves previous warning state).
    pub dpi_disabled: Option<bool>,
    /// Any reconciliation failure that should be surfaced and retried.
    pub error: Option<ControllerError>,
    /// Tracked and released `FirewallPolicy` resources after this pass.
    pub tracked: Vec<TrackedResource>,
    /// Live policy names observed on the controller at the end of the pass, keyed by `id`.
    pub live_names: BTreeMap<String, String>,
    /// Pass 2 alert-only untracked `PicketEdge:` firewall policies.
    pub untracked: Vec<UntrackedResource>,
    /// True iff every non-Gateway, non-External zone currently has its owned (non-released)
    /// `ExternalDns` (`:53, :853` IPv4+IPv6) policy verified and ordered cleanly. Used to gate
    /// omitting `:853/tcp` from `PICKET-DNS6` in `picket-edge-helper`.
    pub external_dot_armed: bool,
    /// True iff every non-Gateway, non-External zone currently has its owned (non-released)
    /// `GatewayDns` (`:53` IPv4+IPv6) policy verified and ordered cleanly.
    pub gateway_dns_armed: bool,
    /// True when this pass had to create, modify, or reorder any `GatewayDns` (`:53`) policy,
    /// meaning uninterrupted gateway firewall protection cannot be claimed across a concurrent
    /// redirect gap.
    pub gateway_dns_repaired: bool,
    /// The redirected networks whose DNS the zone firewall may drop. `None` when the pass couldn't
    /// tell.
    pub redirects_blocked: Option<Vec<Blocked>>,
    /// The redirected networks, by `_id`, whose policy is in UniFi, or may be though UniFi doesn't list it, but
    /// couldn't be brought up to date: it may let through only the port their redirect goes to now.
    pub redirects_outdated: BTreeSet<String>,
    /// What the next pass gets as `stuck`.
    pub stuck: Stuck,
    /// The next pass gets this as [`Absent::since`].
    pub absent: BTreeMap<String, i64>,
    /// The fields in use in Picket's policies that it doesn't know. `None` when the pass couldn't tell.
    pub unknown_fields: Option<BTreeSet<String>>,
    /// Whether the pass should be retried soon.
    pub retry: bool,
}

async fn send_json(
    client: &ControllerClient,
    gate: &dyn Gate,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ControllerError> {
    gate.may_write().await?;
    let still = || gate.still_open();
    let reply = client.call_while(method, path, body, MAX_SMALL, &still).await?;
    if reply.status.is_success() && !reply.body.as_ref().is_ok_and(|b| !b.is_empty()) {
        return Ok(Value::Null);
    }
    decode(path, &reply)
}

/// Re-fetches the live policy list after an earlier write in the same pass so an administrator's
/// mid-pass takeover (stripping prefix or marker) releases the policy instead of overwriting or
/// deleting it.
async fn refresh_live_ownership(
    client: &ControllerClient,
    integration_site_id: &str,
    live_by_id: &mut BTreeMap<String, FirewallPolicy>,
    tracked: &mut [TrackedResource],
    absent: &mut BTreeMap<String, i64>,
) -> Result<(), ControllerError> {
    let Some(fresh) = list_firewall_policies(client, integration_site_id).await? else {
        return Err(ControllerError::new(
            code::NOT_FOUND,
            "firewall policy endpoint became unavailable mid-pass",
        ));
    };
    *live_by_id = fresh.into_iter().map(|p| (p.id.clone(), p)).collect();
    absent.retain(|id, _| !live_by_id.contains_key(id));
    for entry in tracked.iter_mut() {
        if let Some(live) = live_by_id.get(&entry.unifi_id) {
            entry.name = Some(live.name.clone());
            if !entry.released && !entry_is_owned(entry, live) {
                entry.released = true;
            }
        }
    }
    Ok(())
}

struct LoadedSite {
    integration_site_id: String,
    gateway_id: String,
    external_id: String,
    target_zones: Vec<FirewallZone>,
    networks: Result<Vec<WNetwork>, ControllerError>,
    dpi_disabled: Option<bool>,
    live_policies: Vec<FirewallPolicy>,
}

enum LoadResult {
    Ready(LoadedSite),
    Unsupported(String),
    Error(ControllerError),
}

fn validate_zones(zones: &[FirewallZone]) -> Result<(), ControllerError> {
    let mut zone_ids = BTreeSet::new();
    for (i, z) in zones.iter().enumerate() {
        if !is_object_id(&z.id) {
            return Err(ControllerError::new(
                code::INCOMPATIBLE,
                format!("firewall zone {i} has an invalid id"),
            ));
        }
        if !zone_ids.insert(z.id.as_str()) {
            return Err(ControllerError::new(
                code::INCOMPATIBLE,
                format!("firewall zone {} is listed twice", crate::diag::cap(&z.id)),
            ));
        }
    }
    Ok(())
}

async fn load_reconcile_inputs(
    client: &ControllerClient,
    legacy_site_name: &str,
    redirects: &Redirects,
) -> LoadResult {
    let integration_site_id = match resolve_integration_site_id(client, legacy_site_name).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            return LoadResult::Unsupported(
                "this UniFi controller does not expose Integration API v1 firewall policies".into(),
            );
        }
        Err(e) => return LoadResult::Error(e),
    };
    let zones = match fetch_all_pages::<FirewallZone>(
        client,
        |offset, limit| firewall_zones_path(&integration_site_id, offset, limit),
        MAX_ZONES,
    )
    .await
    {
        Ok(Some(z)) => z,
        Ok(None) => {
            return LoadResult::Unsupported(
                "this UniFi controller does not expose zone-based firewall zones".into(),
            );
        }
        Err(e) => return LoadResult::Error(e),
    };
    if let Err(e) = validate_zones(&zones) {
        return LoadResult::Error(e);
    }
    let (Some(gateway), Some(external)) = (
        find_system_zone(&zones, "Gateway"),
        find_system_zone(&zones, "External"),
    ) else {
        return LoadResult::Unsupported(
            "this UniFi controller has no Gateway or External firewall zone".into(),
        );
    };
    let gateway_id = gateway.id.clone();
    let external_id = external.id.clone();
    let dpi_disabled = check_dpi_disabled(client, legacy_site_name).await;
    let live_policies = match list_firewall_policies(client, &integration_site_id).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return LoadResult::Unsupported(
                "this UniFi controller does not expose Integration API v1 firewall policies".into(),
            );
        }
        Err(e) => return LoadResult::Error(e),
    };
    let networks = if redirects.networks.is_empty() {
        Ok(Vec::new())
    } else {
        legacy_list(client, &networks_path(legacy_site_name, None), MAX_META_BYTES).await
    };
    let mut target_zones: Vec<FirewallZone> = zones
        .into_iter()
        .filter(|z| z.id != gateway_id && z.id != external_id)
        .collect();
    target_zones.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    LoadResult::Ready(LoadedSite {
        integration_site_id,
        gateway_id,
        external_id,
        target_zones,
        networks,
        dpi_disabled,
        live_policies,
    })
}

fn build_desired_policies(
    target_zones: &[FirewallZone],
    gateway_id: &str,
    external_id: &str,
    dpi_app_ids: Option<&[u64]>,
    redirected: &[ZoneRedirects],
    tracked: &[TrackedResource],
    live: &BTreeMap<String, FirewallPolicy>,
) -> Vec<DesiredPolicy> {
    let mut desired = Vec::with_capacity(target_zones.len() * 3 + redirected.len());
    // First, so that a pass cut short has let redirected DNS through before anything else.
    for z in redirected {
        // An administrator's copy may have the marker too.
        let own = tracked.iter().find(|t| t.logical_key == z.key() && !t.released);
        let marker = PolicyKind::RedirectDns.marker(&z.zone.id);
        let own = own
            .and_then(|t| live.get(&t.unifi_id))
            .or_else(|| live.values().find(|p| is_owned_live(p, &marker)));
        desired.extend(DesiredPolicy::redirect_dns(z, gateway_id, own));
    }
    for zone in target_zones {
        desired.push(DesiredPolicy::gateway_dns(zone, gateway_id));
        desired.push(DesiredPolicy::external_dns(zone, external_id));
    }
    if let Some(ids) = dpi_app_ids {
        for zone in target_zones {
            desired.push(DesiredPolicy::external_dpi_dns(zone, external_id, ids));
        }
    }
    desired
}

impl ZoneRedirects {
    fn key(&self) -> String {
        PolicyKind::RedirectDns.logical_key(&self.zone.id)
    }
}

struct ReconcileCtx<'a> {
    stuck: &'a Stuck,
    /// [`Stuck::unknown`] with what this pass tried.
    tried: BTreeMap<String, BTreeMap<String, Value>>,
    /// The policies created or changed in this pass.
    written: BTreeSet<String>,
    redirected: &'a [ZoneRedirects],
    client: &'a ControllerClient,
    gate: &'a dyn Gate,
    integration_site_id: &'a str,
    legacy_site_name: &'a str,
    tracked: Vec<TrackedResource>,
    /// [`Outcome::absent`]: without those that a later list of this pass has.
    absent: BTreeMap<String, i64>,
    live_by_id: BTreeMap<String, FirewallPolicy>,
    owned_by_pair: BTreeMap<(String, String), Vec<String>>,
    armed_ext_zones: BTreeSet<String>,
    ordered_ext_zones: BTreeSet<String>,
    armed_gw_zones: BTreeSet<String>,
    ordered_gw_zones: BTreeSet<String>,
    /// The user-defined policies ahead of UniFi's own, per zone, towards `Gateway`.
    gw_order: BTreeMap<String, Vec<String>>,
    /// Why a `RedirectDns` policy couldn't be written or put in its place, by logical key.
    redirect_errors: BTreeMap<String, ControllerError>,
    first_error: Option<ControllerError>,
    /// The first about a `RedirectDns` policy, which must not hide one about a block.
    allow_error: Option<ControllerError>,
    /// The kind and name of the policy that the work now is about.
    about: Option<(PolicyKind, String)>,
    last_error: Option<ControllerError>,
    not_granted: bool,
    retry: bool,
    aborted: bool,
    wrote_any: bool,
    gateway_dns_repaired: bool,
}

impl<'a> ReconcileCtx<'a> {
    fn record_error(&mut self, e: ControllerError) {
        if is_pass_abort_error(&e) {
            self.aborted = true;
        }
        self.record_local_error(e);
    }

    fn record_local_error(&mut self, e: ControllerError) {
        self.not_granted |= e.code == code::NOT_GRANTED;
        self.last_error = Some(e.clone());
        let first = match &self.about {
            Some((PolicyKind::RedirectDns, _)) => &mut self.allow_error,
            _ => &mut self.first_error,
        };
        first.get_or_insert_with(|| match &self.about {
            // UniFi's refusal doesn't say which policy it was.
            Some((_, name)) if !e.detail.contains(name) => {
                ControllerError::new(e.code, format!("{name}: {}", e.detail))
            }
            _ => e,
        });
        self.retry = true;
    }

    async fn refresh_if_wrote(&mut self) -> bool {
        if !self.wrote_any {
            return true;
        }
        match refresh_live_ownership(
            self.client,
            self.integration_site_id,
            &mut self.live_by_id,
            &mut self.tracked,
            &mut self.absent,
        )
        .await
        {
            Ok(()) => true,
            Err(e) => {
                self.record_error(e);
                false
            }
        }
    }

    fn find_or_adopt_tracked(&mut self, want: &DesiredPolicy) -> Result<Option<usize>, ()> {
        // Also one that isn't listed and waits ([`still_recorded`]): another with its marks may be a copy.
        if let Some(idx) = self
            .tracked
            .iter()
            .position(|t| t.logical_key == want.logical_key && !t.released)
        {
            return Ok(Some(idx));
        }
        let matches = with_marker(self.live_by_id.values(), &want.marker);
        match matches.as_slice() {
            [one] => {
                // The pass can have begun with a list that lacked one that was to be deleted.
                self.tracked.retain(|t| t.unifi_id != one.id);
                self.tracked.push(TrackedResource {
                    logical_key: want.logical_key.clone(),
                    kind: ResourceKind::FirewallPolicy,
                    unifi_id: one.id.clone(),
                    name: Some(one.name.clone()),
                    site: Some(self.legacy_site_name.to_owned()),
                    marker: Some(want.marker.clone()),
                    released: false,
                    networks: BTreeMap::new(),
                    extra: BTreeMap::new(),
                });
                Ok(Some(self.tracked.len() - 1))
            }
            [] => Ok(None),
            _ => {
                self.record_local_error(ControllerError::new(
                    code::INCOMPATIBLE,
                    format!(
                        "multiple firewall policies carry marker [{}]; remove duplicates in UniFi",
                        want.marker
                    ),
                ));
                Err(())
            }
        }
    }

    fn is_stuck(&self, live: &FirewallPolicy, want: &DesiredPolicy) -> bool {
        self.stuck
            .narrowed
            .get(&live.id)
            .is_some_and(|(kept, sent)| kept == live && *sent == want.request)
    }

    /// Whether a write may put `live` right: it isn't as Picket wants it, or has a field Picket doesn't
    /// know and hasn't tried to clear.
    fn needs_write(&self, live: &FirewallPolicy, want: &DesiredPolicy) -> bool {
        let tried = self.tried.get(&live.id);
        !policy_matches_desired(live, want)
            || unknown_fields(live).any(|(k, v)| tried.and_then(|t| t.get(k)) != Some(v))
    }

    /// Notes that a write was tried for the unknown fields of `live`.
    fn note_tried(&mut self, live: &FirewallPolicy) {
        let fields = unknown_fields(live).map(|(k, v)| (k.clone(), v.clone()));
        self.tried.entry(live.id.clone()).or_default().extend(fields);
    }

    /// Reports the policies that still have a field Picket's write should have removed and that narrows them.
    fn find_stuck(
        &mut self,
        desired: &[DesiredPolicy],
        live_by_id: &BTreeMap<&str, &FirewallPolicy>,
    ) -> BTreeMap<String, (FirewallPolicy, FirewallPolicyRequest)> {
        let mut out = BTreeMap::new();
        for want in desired {
            let own = self
                .tracked
                .iter()
                .find(|t| t.logical_key == want.logical_key && !t.released);
            let Some(live) = own
                .and_then(|t| live_by_id.get(t.unifi_id.as_str()))
                .filter(|live| is_owned_live(live, &want.marker))
                .filter(|live| self.written.contains(&live.id) || self.is_stuck(live, want))
            else {
                continue;
            };
            let Some(field) = added_policy_field(live, &want.request) else {
                continue;
            };
            out.insert(live.id.clone(), ((*live).clone(), want.request.clone()));
            let e = ControllerError::new(
                code::MISMATCH,
                format!(
                    "UniFi's policy {:?} may be narrowed by its field {:?}, which Picket's write didn't remove",
                    crate::diag::truncate(&live.name, 64),
                    crate::diag::truncate(&field, 64),
                ),
            );
            self.about = Some((want.kind, want.request.name.clone()));
            if want.kind == PolicyKind::RedirectDns {
                self.redirect_errors.insert(want.logical_key.clone(), e.clone());
            }
            self.record_local_error(e);
            self.about = None;
        }
        out
    }

    async fn repair_tracked_policy(&mut self, idx: usize, want: &DesiredPolicy) -> Option<String> {
        let id = self.tracked[idx].unifi_id.clone();
        let Some(listed) = self.live_by_id.get(&id) else {
            self.retry = true;
            return None;
        };
        if !self.needs_write(listed, want) {
            return Some(id);
        }
        if !self.refresh_if_wrote().await {
            return None;
        }
        if self.tracked[idx].released {
            return None;
        }
        let Some(live) = self.live_by_id.get(&id).cloned() else {
            self.retry = true;
            return None;
        };
        if !self.needs_write(&live, want) || self.is_stuck(&live, want) {
            return Some(id);
        }
        let body = match encode_json("firewall policy", &want.request) {
            Ok(v) => v,
            Err(e) => {
                self.record_local_error(e);
                return None;
            }
        };
        let path = firewall_policies_path(self.integration_site_id, Some(&id));
        match send_json(self.client, self.gate, Method::PUT, &path, Some(&body)).await {
            Ok(v) => {
                self.note_tried(&live);
                self.wrote_any = true;
                self.written.insert(id.clone());
                if want.kind == PolicyKind::GatewayDns {
                    self.gateway_dns_repaired = true;
                }
                if let Ok(updated) = serde_json::from_value::<FirewallPolicy>(v)
                    && updated.id == id
                {
                    self.tracked[idx].name = Some(updated.name.clone());
                    self.live_by_id.insert(id.clone(), updated);
                }
                Some(id)
            }
            // UniFi refused a write that only an unknown field asked for: the policy stays as good as it was.
            Err(e) if !is_pass_abort_error(&e) && policy_matches_desired(&live, want) => {
                self.note_tried(&live);
                Some(id)
            }
            Err(e) => {
                self.record_error(e);
                None
            }
        }
    }

    async fn create_managed_policy(&mut self, want: &DesiredPolicy) -> Option<String> {
        let body = match encode_json("firewall policy", &want.request) {
            Ok(v) => v,
            Err(e) => {
                self.record_local_error(e);
                return None;
            }
        };
        let path = firewall_policies_path(self.integration_site_id, None);
        let reply = match send_json(self.client, self.gate, Method::POST, &path, Some(&body)).await {
            Ok(v) => v,
            Err(e) => {
                self.record_error(e);
                return None;
            }
        };
        self.wrote_any = true;
        if want.kind == PolicyKind::GatewayDns {
            self.gateway_dns_repaired = true;
        }
        match serde_json::from_value::<FirewallPolicy>(reply) {
            Ok(created) if is_object_id(&created.id) => {
                let id = created.id.clone();
                self.tracked.push(TrackedResource {
                    logical_key: want.logical_key.clone(),
                    kind: ResourceKind::FirewallPolicy,
                    unifi_id: id.clone(),
                    name: Some(created.name.clone()),
                    site: Some(self.legacy_site_name.to_owned()),
                    marker: Some(want.marker.clone()),
                    released: false,
                    networks: BTreeMap::new(),
                    extra: BTreeMap::new(),
                });
                self.written.insert(id.clone());
                self.live_by_id.insert(id.clone(), created);
                Some(id)
            }
            _ => {
                self.record_local_error(ControllerError::new(
                    code::INCOMPATIBLE,
                    "firewall policy create reply had no valid id",
                ));
                None
            }
        }
    }

    async fn reconcile_desired_policies(&mut self, desired: &[DesiredPolicy]) {
        for want in desired {
            if self.aborted {
                break;
            }
            if self
                .tracked
                .iter()
                .any(|t| t.logical_key == want.logical_key && t.released)
            {
                continue;
            }
            self.last_error = None;
            self.about = Some((want.kind, want.request.name.clone()));
            let managed_id = match self.find_or_adopt_tracked(want) {
                Ok(Some(idx)) => self.repair_tracked_policy(idx, want).await,
                Ok(None) => self.create_managed_policy(want).await,
                Err(()) => None,
            };
            if matches!(want.kind, PolicyKind::RedirectDns)
                && managed_id.is_none()
                && let Some(e) = &self.last_error
            {
                self.redirect_errors.insert(want.logical_key.clone(), e.clone());
            }
            if let Some(id) = managed_id {
                self.owned_by_pair
                    .entry((want.src_zone_id.clone(), want.dst_zone_id.clone()))
                    .or_default()
                    .push(id);
                if want.kind == PolicyKind::ExternalDns {
                    self.armed_ext_zones.insert(want.src_zone_id.clone());
                } else if want.kind == PolicyKind::GatewayDns {
                    self.armed_gw_zones.insert(want.src_zone_id.clone());
                }
            }
        }
        self.about = None;
    }

    /// Notes which networks each policy for redirected DNS has, but none that UniFi refused to add. One that
    /// has its place in a zone now is no longer noted for another.
    fn record_networks(&mut self) {
        for t in &mut self.tracked {
            let (here, elsewhere): (Vec<_>, Vec<_>) =
                self.redirected.iter().partition(|z| z.key() == t.logical_key);
            t.networks
                .retain(|id, _| !elsewhere.iter().any(|z| z.ids.contains_key(id)));
            if let (Some(z), Some(live)) = (here.first(), self.live_by_id.get(&t.unifi_id)) {
                let before = std::mem::replace(&mut t.networks, z.ids.clone());
                let source = live.source.traffic_filter.as_ref().and_then(Source::of);
                t.networks.retain(|network, id| match &source {
                    Some(s) if z.in_source(s, id) => true,
                    // With its old addresses, if UniFi refused to change them.
                    Some(Source::Ranges(_)) => before.contains_key(network),
                    Some(Source::Networks(_)) => false,
                    None => true,
                });
            }
        }
    }

    fn preserve_incomplete_dpi_policies(&mut self, target_zones: &[FirewallZone], external_id: &str) {
        for zone in target_zones {
            let key = PolicyKind::ExternalDpiDns.logical_key(&zone.id);
            let own = |t: &&TrackedResource| {
                t.logical_key == key && !t.released && self.live_by_id.contains_key(&t.unifi_id)
            };
            if let Some(entry) = self.tracked.iter().find(own) {
                self.owned_by_pair
                    .entry((zone.id.clone(), external_id.to_owned()))
                    .or_default()
                    .push(entry.unifi_id.clone());
            }
        }
    }

    async fn delete_obsolete_policy(&mut self, id: &str) {
        if !self.refresh_if_wrote().await {
            return;
        }
        if self.tracked.iter().any(|t| t.unifi_id == id && t.released) {
            return;
        }
        if !self.live_by_id.contains_key(id) {
            self.retry = true;
            return;
        }
        let path = firewall_policies_path(self.integration_site_id, Some(id));
        match send_json(self.client, self.gate, Method::DELETE, &path, None).await {
            Ok(_) => {
                self.wrote_any = true;
                // UniFi can say so and keep it, and one list can lack it: the next passes look.
                self.retry = true;
                self.live_by_id.remove(id);
                for t in self.tracked.iter_mut().filter(|t| t.unifi_id == id) {
                    if !t.logical_key.starts_with(DELETED) {
                        t.logical_key.insert_str(0, DELETED);
                    }
                }
            }
            Err(e) if e.code == code::NOT_FOUND => {
                self.live_by_id.remove(id);
                self.tracked.retain(|t| t.unifi_id != id);
            }
            Err(e) => self.record_error(e),
        }
    }

    async fn sweep_obsolete_policies(&mut self, obsolete: &[String]) {
        for id in obsolete {
            if self.aborted {
                break;
            }
            self.delete_obsolete_policy(id).await;
        }
    }

    async fn reconcile_pair_ordering(
        &mut self,
        src_zone: &str,
        dst_zone: &str,
        gateway_id: &str,
        managed_ids: &[String],
    ) -> bool {
        let path = firewall_policy_ordering_path(self.integration_site_id, src_zone, dst_zone);
        let reply = match self.client.call(Method::GET, &path, None, MAX_META_BYTES).await {
            Ok(r) => r,
            Err(e) => {
                self.record_error(e);
                return false;
            }
        };
        let env: FirewallPolicyOrderingEnvelope = match decode(&path, &reply) {
            Ok(v) => v,
            Err(e) => {
                self.record_error(e);
                return false;
            }
        };
        let policy_refs: BTreeMap<String, &FirewallPolicy> =
            self.live_by_id.iter().map(|(k, v)| (k.clone(), v)).collect();
        let (allows, blocks) = managed_ids
            .iter()
            .cloned()
            .fold((Vec::new(), Vec::new()), |mut to, id| {
                let entry = self.tracked.iter().find(|t| t.unifi_id == id);
                match self
                    .redirected
                    .iter()
                    .find(|z| entry.is_some_and(|t| t.logical_key == z.key()))
                {
                    Some(z) => to.0.push((id, z)),
                    None => to.1.push(id),
                }
                to
            });
        let planned = plan_pair(&env.ordered_firewall_policy_ids, &blocks, &allows, &policy_refs);
        let (planned, blocks_move) = match planned {
            Ok(p) => p,
            Err(e) => {
                self.record_local_error(e);
                return false;
            }
        };
        let Some(new_order) = planned else {
            if dst_zone == gateway_id {
                self.gw_order.insert(
                    src_zone.to_owned(),
                    env.ordered_firewall_policy_ids.before_system_defined,
                );
            }
            return true;
        };
        let body = match encode_json(
            "policy ordering",
            &FirewallPolicyOrderingEnvelope {
                ordered_firewall_policy_ids: new_order,
            },
        ) {
            Ok(v) => v,
            Err(e) => {
                self.record_local_error(e);
                return false;
            }
        };
        match send_json(self.client, self.gate, Method::PUT, &path, Some(&body)).await {
            Ok(_) => {
                self.wrote_any = true;
                self.gateway_dns_repaired |= dst_zone == gateway_id && blocks_move;
            }
            Err(e) => {
                self.record_error(e);
                return false;
            }
        }
        // Read back ordering independently: an accepted PUT alone does not prove active order.
        let verify_reply = match self.client.call(Method::GET, &path, None, MAX_META_BYTES).await {
            Ok(r) => r,
            Err(e) => {
                self.record_error(e);
                return false;
            }
        };
        let after: FirewallPolicyOrderingEnvelope = match decode(&path, &verify_reply) {
            Ok(v) => v,
            Err(e) => {
                self.record_error(e);
                return false;
            }
        };
        match plan_pair(&after.ordered_firewall_policy_ids, &blocks, &allows, &policy_refs) {
            Ok((None, _)) => {
                if dst_zone == gateway_id {
                    self.gw_order.insert(
                        src_zone.to_owned(),
                        after.ordered_firewall_policy_ids.before_system_defined,
                    );
                }
                true
            }
            Ok((Some(_), _)) => {
                self.record_local_error(ControllerError::new(
                    code::MISMATCH,
                    "firewall policy ordering read-back did not reflect the requested order",
                ));
                false
            }
            Err(e) => {
                self.record_local_error(e);
                false
            }
        }
    }

    async fn reconcile_policy_ordering(&mut self, external_id: &str, gateway_id: &str) {
        let pairs: Vec<((String, String), Vec<String>)> = self
            .owned_by_pair
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for ((src_zone, dst_zone), managed_ids) in pairs {
            if self.aborted {
                break;
            }
            self.last_error = None;
            let ordered = self
                .reconcile_pair_ordering(&src_zone, &dst_zone, gateway_id, &managed_ids)
                .await;
            if !ordered
                && dst_zone == gateway_id
                && let Some(e) = &self.last_error
            {
                for z in self.redirected.iter().filter(|z| z.zone.id == src_zone) {
                    self.redirect_errors.entry(z.key()).or_insert_with(|| e.clone());
                }
            }
            if ordered {
                if dst_zone == external_id {
                    self.ordered_ext_zones.insert(src_zone.clone());
                }
                if dst_zone == gateway_id {
                    self.ordered_gw_zones.insert(src_zone);
                }
            }
        }
    }

    /// The policies as they are at the end of the pass, and whether they could be read.
    async fn final_policies(&mut self) -> (Vec<FirewallPolicy>, bool) {
        let error = if self.wrote_any {
            match list_firewall_policies(self.client, self.integration_site_id).await {
                Ok(Some(refreshed)) => return (refreshed, true),
                Ok(None) => Some(ControllerError::new(
                    code::NOT_FOUND,
                    "firewall policy list unavailable on post-write verification",
                )),
                Err(e) => Some(e),
            }
        } else {
            None
        };
        let read = error.is_none();
        if let Some(e) = error {
            self.record_error(e);
        }
        (std::mem::take(&mut self.live_by_id).into_values().collect(), read)
    }

    /// Whether the zone's policy of `kind` is Picket's and in UniFi as it wants it.
    fn verified(
        &self,
        desired: &[DesiredPolicy],
        live_by_id: &BTreeMap<&str, &FirewallPolicy>,
        kind: PolicyKind,
        zone_id: &str,
    ) -> bool {
        let Some(want) = desired
            .iter()
            .find(|d| d.kind == kind && d.src_zone_id == zone_id)
        else {
            return false;
        };
        self.tracked
            .iter()
            .find(|t| t.logical_key == want.logical_key && !t.released)
            .and_then(|t| live_by_id.get(t.unifi_id.as_str()).map(|live| (t, *live)))
            .is_some_and(|(t, live)| entry_is_owned(t, live) && policy_matches_desired(live, want))
    }

    /// The [`unknown_fields`] of all of Picket's policies.
    fn all_unknown_fields(&self, live_by_id: &BTreeMap<&str, &FirewallPolicy>) -> BTreeSet<String> {
        self.tracked
            .iter()
            .filter(|t| !t.released)
            .filter_map(|t| live_by_id.get(t.unifi_id.as_str()))
            .flat_map(|live| unknown_fields(live))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// [`Self::blocked_redirects`] of every zone, with the networks in no zone (`unplaced`).
    fn all_blocked_redirects(
        &self,
        unplaced: Vec<Blocked>,
        desired: &[DesiredPolicy],
        live_by_id: &BTreeMap<&str, &FirewallPolicy>,
    ) -> (Vec<Blocked>, BTreeSet<String>) {
        let mut all = (unplaced, BTreeSet::new());
        for z in self.redirected {
            let (blocked, outdated) = self.blocked_redirects(z, desired, live_by_id);
            all.0.extend(blocked);
            all.1.extend(outdated);
        }
        all
    }

    /// What of `z`'s redirected DNS the zone firewall may drop, and `z`'s networks if its policy is
    /// out of date, or isn't listed and may be.
    fn blocked_redirects(
        &self,
        z: &ZoneRedirects,
        desired: &[DesiredPolicy],
        live_by_id: &BTreeMap<&str, &FirewallPolicy>,
    ) -> (Vec<Blocked>, BTreeSet<String>) {
        let zone = z.zone.id.as_str();
        let own = self.tracked.iter().find(|t| t.logical_key == z.key());
        let released = own.is_some_and(|t| t.released);
        let own = own.filter(|t| !t.released).map(|t| t.unifi_id.as_str());
        let written = self.verified(desired, live_by_id, PolicyKind::RedirectDns, zone);
        let placed = written && self.ordered_gw_zones.contains(zone);
        let outdated = if !written && own.is_some() {
            z.ids.keys().cloned().collect()
        } else {
            BTreeSet::new()
        };
        // Without the order nothing shows what a policy somebody took over lets through.
        let Some(order) = self.gw_order.get(zone).filter(|_| placed || released) else {
            let error = self.redirect_errors.get(&z.key());
            let why = error
                .or(self.last_error.as_ref().filter(|_| self.aborted))
                .map_or_else(
                    || "Picket's policy for it isn't in place".to_owned(),
                    |e| format!("Picket's policy for it isn't in place: {} ({})", e.detail, e.code),
                );
            return (vec![z.blocked(&why)], outdated);
        };
        // A policy an administrator took over is theirs to order and change.
        let mut blocked = dns_allow::blocked_above(z, order, live_by_id, own);
        let live = own.and_then(|id| live_by_id.get(id));
        if let Some(source) = live.and_then(|p| Source::of(p.source.traffic_filter.as_ref()?)) {
            let mut waiting =
                z.blocked("Picket's policy gets it once UniFi says the other networks' addresses");
            let missing = z.networks.iter().filter(|(id, _)| !z.in_source(&source, id));
            waiting.networks = missing.map(|(_, name)| name.clone()).collect();
            blocked.extend((!waiting.networks.is_empty()).then_some(waiting));
        }
        (blocked, outdated)
    }
}

/// Whether `entry`'s record stays. `live` is its policy, if UniFi lists it. One that is missing may only be left
/// out of this list: it stays recorded, and isn't made again, until it has been missing for as long as a redirect
/// may be ([`UNLISTED_S`]). Otherwise there would be two, and one that an administrator took over would get
/// Picket's beside it.
fn still_recorded(
    entry: &mut TrackedResource,
    live: Option<&FirewallPolicy>,
    absent: &Absent,
    since: &mut BTreeMap<String, i64>,
) -> bool {
    if let Some(live) = live {
        entry.name = Some(live.name.clone());
        entry.released = !entry_is_owned(entry, live);
        return true;
    }
    let first = absent.since.get(&entry.unifi_id).copied().unwrap_or(absent.boot);
    let waits = absent.boot.saturating_sub(first) < UNLISTED_S;
    if waits {
        since.insert(entry.unifi_id.clone(), first);
    }
    waits
}

/// The zones that UniFi didn't list though a policy made for them is still there: with a zone that is
/// deleted its policies go too. Named as in the policy.
fn hidden_zones(
    tracked: &[TrackedResource],
    live: &BTreeMap<String, FirewallPolicy>,
    listed: &[FirewallZone],
) -> Vec<FirewallZone> {
    let mut out: Vec<FirewallZone> = Vec::new();
    for p in live.values() {
        let zone = p.source.zone_id.as_str();
        // One that an administrator took over tells of its zone too, unless they gave it another.
        let recorded =
            |t: &TrackedResource| t.unifi_id == p.id && t.logical_key.ends_with(&format!(":{zone}"));
        let ours = PolicyKind::ALL.iter().any(|k| is_owned_live(p, &k.marker(zone)));
        if listed.iter().chain(&out).any(|z| z.id == zone) || !(ours || tracked.iter().any(recorded)) {
            continue;
        }
        out.push(FirewallZone {
            id: zone.to_owned(),
            name: p.name.splitn(3, ':').nth(2).unwrap_or(zone).to_owned(),
            ..Default::default()
        });
    }
    out
}

/// In a zone that UniFi didn't list, only the policies that are there are kept up, under the names
/// they have: whether it still takes a new one isn't known.
fn only_existing(
    desired: &mut Vec<DesiredPolicy>,
    hidden: &BTreeSet<String>,
    live: &BTreeMap<String, FirewallPolicy>,
) {
    desired.retain_mut(|d| {
        if !hidden.contains(&d.src_zone_id) {
            return true;
        }
        let own = live.values().find(|p| is_owned_live(p, &d.marker));
        if let Some(p) = own {
            d.request.name.clone_from(&p.name);
        }
        own.is_some()
    });
}

/// The ids of Picket's policies that aren't wanted any more. Told only from the read that says what is
/// wanted: a later one may show a policy whole that this one gave without its marks or its zone.
fn obsolete_policies(
    tracked: &[TrackedResource],
    live: &BTreeMap<String, FirewallPolicy>,
    keep_keys: &BTreeSet<String>,
) -> Vec<String> {
    let has_zone = |id: &str| live.get(id).is_some_and(|p| !p.source.zone_id.is_empty());
    tracked
        .iter()
        .filter(|t| !t.released && !keep_keys.contains(&t.logical_key) && has_zone(&t.unifi_id))
        .map(|t| t.unifi_id.clone())
        .collect()
}

/// The redirected networks by zone, those no zone names, and why the networks couldn't be read.
fn place_redirects(
    redirects: &Redirects,
    networks: Result<Vec<WNetwork>, ControllerError>,
    zones: &[FirewallZone],
    own: &BTreeMap<String, BTreeMap<String, String>>,
) -> (Vec<ZoneRedirects>, Vec<Blocked>, Option<ControllerError>) {
    match networks {
        Ok(listed) if !redirects.ports.is_empty() => {
            let (placed, lost) = dns_allow::by_zone(redirects, &listed, zones, own);
            (placed, lost, None)
        }
        Ok(_) => (Vec::new(), Vec::new(), None),
        Err(e) => (Vec::new(), Vec::new(), Some(e)),
    }
}

/// Reconciles managed UniFi Zone-Based Firewall DNS/DoT/DoH block policies for one site.
///
/// `existing_tracked` holds the `ResourceKind::FirewallPolicy` entries currently recorded for
/// `legacy_site_name` in `unifi-state.json`. Every mutating request calls `gate.may_write()`
/// immediately beforehand. `stuck` and `absent` tell what the last pass that read the policies found.
pub async fn reconcile(
    client: &ControllerClient,
    legacy_site_name: &str,
    existing_tracked: &[TrackedResource],
    redirects: &Redirects,
    stuck: &Stuck,
    absent: &Absent,
    gate: &dyn Gate,
) -> Outcome {
    let mut out = Outcome {
        tracked: existing_tracked.to_vec(),
        ..Default::default()
    };

    let mut site = match load_reconcile_inputs(client, legacy_site_name, redirects).await {
        LoadResult::Ready(s) => s,
        LoadResult::Unsupported(msg) => {
            out.redirects_blocked = Some(redirects.all_blocked(&msg));
            out.unsupported = Some(msg);
            return out;
        }
        LoadResult::Error(e) => {
            out.error = Some(e);
            out.retry = true;
            return out;
        }
    };
    out.dpi_disabled = site.dpi_disabled;
    out.read_ok = true;

    let mut tracked: Vec<TrackedResource> = existing_tracked
        .iter()
        .filter(|r| r.kind == ResourceKind::FirewallPolicy)
        .cloned()
        .collect();
    let live_by_id: BTreeMap<String, FirewallPolicy> = site
        .live_policies
        .into_iter()
        .map(|p| (p.id.clone(), p))
        .collect();
    tracked.retain_mut(|t| {
        let live = live_by_id.get(&t.unifi_id);
        still_recorded(t, live, absent, &mut out.absent)
    });
    restore_listed(&mut tracked, &live_by_id);
    let own = tracked
        .iter()
        .filter(|t| !t.released)
        .filter_map(|t| Some((redirect_zone(t)?.to_owned(), t.networks.clone())))
        .collect();

    // A zone missing from the list says as little as one that names no network.
    let hidden = hidden_zones(&tracked, &live_by_id, &site.target_zones);
    let hidden_ids: BTreeSet<String> = hidden.iter().map(|z| z.id.clone()).collect();
    site.target_zones.extend(hidden);

    // DPI lookup failures or missing app names never block deterministic port rules (A & B) and
    // never delete/weaken existing Rule C policies for active zones.
    let (dpi_app_ids, dpi_error) = if site.target_zones.is_empty() {
        (None, None)
    } else {
        match resolve_dpi_dns_app_ids(client).await {
            DpiLookup::Complete(ids) => (Some(ids), None),
            DpiLookup::Incomplete(err) => (None, Some(err)),
        }
    };

    let (redirected, unplaced, networks_error) =
        place_redirects(redirects, site.networks, &site.target_zones, &own);
    let mut desired = build_desired_policies(
        &site.target_zones,
        &site.gateway_id,
        &site.external_id,
        dpi_app_ids.as_deref(),
        &redirected,
        &tracked,
        &live_by_id,
    );
    only_existing(&mut desired, &hidden_ids, &live_by_id);

    let mut keep_keys: BTreeSet<String> = desired.iter().map(|d| d.logical_key.clone()).collect();
    // One that can't be brought up to date now isn't unwanted.
    keep_keys.extend(redirected.iter().map(ZoneRedirects::key));
    let mut keep_all = |kind: PolicyKind| {
        keep_keys.extend(site.target_zones.iter().map(|z| kind.logical_key(&z.id)));
    };
    if dpi_app_ids.is_none() {
        keep_all(PolicyKind::ExternalDpiDns);
    }
    if networks_error.is_some() {
        // Which networks and zones still need one isn't known.
        keep_all(PolicyKind::RedirectDns);
    }
    let obsolete = obsolete_policies(&tracked, &live_by_id, &keep_keys);

    let mut ctx = ReconcileCtx {
        stuck,
        tried: stuck.unknown.clone(),
        written: BTreeSet::new(),
        redirected: &redirected,
        client,
        gate,
        integration_site_id: &site.integration_site_id,
        legacy_site_name,
        tracked,
        live_by_id,
        owned_by_pair: BTreeMap::new(),
        armed_ext_zones: BTreeSet::new(),
        ordered_ext_zones: BTreeSet::new(),
        armed_gw_zones: BTreeSet::new(),
        ordered_gw_zones: BTreeSet::new(),
        gw_order: BTreeMap::new(),
        redirect_errors: BTreeMap::new(),
        retry: dpi_error.is_some() || networks_error.is_some() || !out.absent.is_empty(),
        absent: std::mem::take(&mut out.absent),
        first_error: dpi_error,
        allow_error: networks_error.clone(),
        about: None,
        last_error: None,
        not_granted: false,
        aborted: false,
        wrote_any: false,
        gateway_dns_repaired: false,
    };

    ctx.reconcile_desired_policies(&desired).await;
    if networks_error.is_none() {
        ctx.record_networks();
    }

    if dpi_app_ids.is_none() {
        ctx.preserve_incomplete_dpi_policies(&site.target_zones, &site.external_id);
    }
    if !ctx.aborted {
        ctx.sweep_obsolete_policies(&obsolete).await;
    }
    if !ctx.aborted {
        // Read even where Picket has no policy left to order: an administrator may have taken over
        // each of them.
        for z in &redirected {
            let pair = (z.zone.id.clone(), site.gateway_id.clone());
            ctx.owned_by_pair.entry(pair).or_default();
        }
        ctx.reconcile_policy_ordering(&site.external_id, &site.gateway_id)
            .await;
    }

    let (live_policies, refreshed_ok) = ctx.final_policies().await;
    let live_by_id: BTreeMap<&str, &FirewallPolicy> =
        live_policies.iter().map(|p| (p.id.as_str(), p)).collect();
    ctx.absent.retain(|id, _| !live_by_id.contains_key(id.as_str()));
    out.absent = std::mem::take(&mut ctx.absent);
    out.stuck.narrowed = if refreshed_ok {
        ctx.tried.retain(|id, _| live_by_id.contains_key(id.as_str()));
        ctx.find_stuck(&desired, &live_by_id)
    } else {
        stuck.narrowed.clone()
    };
    out.stuck.unknown.clone_from(&ctx.tried);
    out.unknown_fields = refreshed_ok.then(|| ctx.all_unknown_fields(&live_by_id));
    let policy_verified =
        |kind: PolicyKind, zone_id: &str| ctx.verified(&desired, &live_by_id, kind, zone_id);

    if networks_error.is_none() && !ctx.not_granted {
        let (blocked, outdated) = ctx.all_blocked_redirects(unplaced, &desired, &live_by_id);
        out.redirects_blocked = Some(blocked);
        out.redirects_outdated = outdated;
    }

    out.live_names = live_policies
        .iter()
        .map(|p| (p.id.clone(), p.name.clone()))
        .collect();
    let live_resources: Vec<LiveResource> = live_policies
        .iter()
        .filter(|p| !p.metadata.is_system_defined())
        .map(|p| LiveResource {
            kind: ResourceKind::FirewallPolicy,
            unifi_id: p.id.clone(),
            name: p.name.clone(),
            site: Some(legacy_site_name.to_owned()),
        })
        .collect();
    out.untracked = find_untracked_resources(ManagedOwner::Edge, &[], &live_resources, &ctx.tracked);
    out.external_dot_armed = !ctx.aborted
        && refreshed_ok
        && !site.target_zones.is_empty()
        && site.target_zones.iter().all(|z| {
            ctx.armed_ext_zones.contains(&z.id)
                && ctx.ordered_ext_zones.contains(&z.id)
                && policy_verified(PolicyKind::ExternalDns, &z.id)
        });
    out.gateway_dns_armed = !ctx.aborted
        && refreshed_ok
        && !site.target_zones.is_empty()
        && site.target_zones.iter().all(|z| {
            ctx.armed_gw_zones.contains(&z.id)
                && ctx.ordered_gw_zones.contains(&z.id)
                && policy_verified(PolicyKind::GatewayDns, &z.id)
        });
    out.tracked = ctx.tracked;
    out.gateway_dns_repaired = ctx.gateway_dns_repaired;
    out.retry = ctx.retry;
    out.error = ctx.first_error.or(ctx.allow_error);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_policy(id: &str, action: &str, has_dst_filter: bool, has_proto_filter: bool) -> FirewallPolicy {
        FirewallPolicy {
            id: id.into(),
            enabled: true,
            name: id.into(),
            description: String::new(),
            index: None,
            action: FirewallPolicyAction {
                kind: action.into(),
                allow_return_traffic: None,
            },
            source: FirewallPolicyEndpoint {
                zone_id: "zone-internal".into(),
                traffic_filter: None,
                other: BTreeMap::new(),
            },
            destination: FirewallPolicyEndpoint {
                zone_id: "zone-external".into(),
                traffic_filter: has_dst_filter.then(|| json!({"type": "IP"})),
                other: BTreeMap::new(),
            },
            ip_protocol_scope: FirewallIpProtocolScope {
                ip_version: "IPV4_AND_IPV6".into(),
                protocol_filter: has_proto_filter
                    .then(|| json!({"type": "PRESET", "preset": {"name": "TCP_UDP"}})),
                other: BTreeMap::new(),
            },
            connection_state_filter: None,
            ipsec_filter: None,
            report_flow_enabled: None,
            schedule: None,
            logging_enabled: true,
            metadata: picket_unifi::api::IntegrationMetadata {
                origin: "USER_DEFINED".into(),
            },
            other: BTreeMap::new(),
        }
    }

    #[test]
    fn policy_name_fits_unifi_ui_limit_and_avoids_long_zone_collisions() {
        let std = policy_name(PolicyKind::ExternalDns, "Internal", "zone-internal");
        assert_eq!(std, "PicketEdge:DNS-Ext:Internal");
        assert!(std.chars().count() <= MAX_UNIFI_UI_NAME_LEN);
        assert!(ManagedOwner::Edge.matches_name(&std));

        let long_a = policy_name(
            PolicyKind::ExternalDpiDns,
            "VeryLongCustomZoneNameOne",
            "zone-uuid-aaa",
        );
        let long_b = policy_name(
            PolicyKind::ExternalDpiDns,
            "VeryLongCustomZoneNameTwo",
            "zone-uuid-bbb",
        );
        assert!(long_a.chars().count() <= MAX_UNIFI_UI_NAME_LEN, "{long_a}");
        assert!(long_b.chars().count() <= MAX_UNIFI_UI_NAME_LEN, "{long_b}");
        assert_ne!(long_a, long_b);
        assert!(ManagedOwner::Edge.matches_name(&long_a));
    }

    #[test]
    fn plan_ordering_preserves_admin_allow_and_handles_broad_disabled_and_scoped_denies() {
        let allow = mk_policy("admin-allow", "ALLOW", true, false);
        let block_all = mk_policy("block-all", "REJECT", false, false);
        let mut disabled_block = mk_policy("disabled-block", "REJECT", false, false);
        disabled_block.enabled = false;
        let mut state_limited_block = mk_policy("state-block", "REJECT", false, false);
        state_limited_block.connection_state_filter = Some(json!(["INVALID"]));
        let mut host_block = mk_policy("host-block", "REJECT", false, false);
        host_block.source.traffic_filter = Some(json!({"type": "IP_ADDRESS"}));
        let mut net_block = mk_policy("net-block", "REJECT", false, false);
        net_block.source.traffic_filter = Some(json!({"type": "NETWORK"}));
        let rule_b = mk_policy("picket-b", "REJECT", true, true);
        let rule_c = mk_policy("picket-c", "REJECT", true, false);

        let policies = BTreeMap::from([
            ("admin-allow".into(), &allow),
            ("block-all".into(), &block_all),
            ("disabled-block".into(), &disabled_block),
            ("state-block".into(), &state_limited_block),
            ("host-block".into(), &host_block),
            ("net-block".into(), &net_block),
            ("picket-b".into(), &rule_b),
            ("picket-c".into(), &rule_c),
        ]);
        let managed = vec!["picket-b".into(), "picket-c".into()];

        // 1. Newly created policies appended below Block All -> moved directly above Block All,
        // keeping admin ALLOW at the top.
        let cur = FirewallPolicyOrdering {
            before_system_defined: vec![
                "admin-allow".into(),
                "block-all".into(),
                "picket-b".into(),
                "picket-c".into(),
            ],
            after_system_defined: vec![],
        };
        let planned = plan_ordering(&cur, &managed, &policies)
            .unwrap()
            .expect("must reorder");
        assert_eq!(
            planned.before_system_defined,
            vec!["admin-allow", "picket-b", "picket-c", "block-all"]
        );
        assert!(planned.after_system_defined.is_empty());

        // Steady state -> Ok(None).
        assert!(plan_ordering(&planned, &managed, &policies).unwrap().is_none());

        // 2. Disabled Block All, state-limited deny, and single-host deny above admin ALLOW must
        // NOT cause Picket rules to jump above admin ALLOW.
        let non_broad = FirewallPolicyOrdering {
            before_system_defined: vec![
                "disabled-block".into(),
                "state-block".into(),
                "host-block".into(),
                "admin-allow".into(),
                "picket-b".into(),
                "picket-c".into(),
                "block-all".into(),
            ],
            after_system_defined: vec![],
        };
        assert!(plan_ordering(&non_broad, &managed, &policies).unwrap().is_none());

        // 3. Per-network Block All IS a catch-all -> Picket rules move above it.
        let below_net_block = FirewallPolicyOrdering {
            before_system_defined: vec![
                "admin-allow".into(),
                "net-block".into(),
                "picket-b".into(),
                "picket-c".into(),
            ],
            after_system_defined: vec![],
        };
        let moved = plan_ordering(&below_net_block, &managed, &policies)
            .unwrap()
            .expect("must move above per-network Block All");
        assert_eq!(
            moved.before_system_defined,
            vec!["admin-allow", "picket-b", "picket-c", "net-block"]
        );

        // 4. Moved to afterSystemDefined -> moved back above Block All, below admin ALLOW.
        let displaced = FirewallPolicyOrdering {
            before_system_defined: vec!["admin-allow".into(), "block-all".into()],
            after_system_defined: vec!["picket-b".into(), "picket-c".into()],
        };
        let recovered = plan_ordering(&displaced, &managed, &policies)
            .unwrap()
            .expect("must recover");
        assert_eq!(
            recovered.before_system_defined,
            vec!["admin-allow", "picket-b", "picket-c", "block-all"]
        );
        assert!(recovered.after_system_defined.is_empty());

        // 5. Missing owned policy ID in ordering list fails explicitly instead of succeeding.
        let missing_id = FirewallPolicyOrdering {
            before_system_defined: vec!["admin-allow".into(), "picket-b".into()],
            after_system_defined: vec![],
        };
        let err = plan_ordering(&missing_id, &managed, &policies).unwrap_err();
        assert_eq!(err.code, code::INCOMPATIBLE);
    }
}
