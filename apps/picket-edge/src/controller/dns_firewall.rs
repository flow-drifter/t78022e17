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
    IntegrationPage, IntegrationSite, Legacy, SiteSetting, dpi_applications_path,
    firewall_policies_page_path, firewall_policies_path, firewall_policy_ordering_path, firewall_zones_path,
    integration_sites_path, settings_path,
};
use picket_unifi::ledger::{
    LiveResource, MAX_UNIFI_UI_NAME_LEN, ManagedOwner, ResourceKind, TrackedResource, UntrackedResource,
    find_untracked_resources,
};

use super::client::{ControllerClient, MAX_SMALL, code, decode, error};
use super::read::MAX_META_BYTES;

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
}

/// Which of the three managed DNS block policies a tracked entry represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyKind {
    GatewayDns,
    ExternalDns,
    ExternalDpiDns,
}

impl PolicyKind {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::GatewayDns => "gw",
            Self::ExternalDns => "ext",
            Self::ExternalDpiDns => "app",
        }
    }

    const fn name_tag(self) -> &'static str {
        match self {
            Self::GatewayDns => "DNS-GW",
            Self::ExternalDns => "DNS-Ext",
            Self::ExternalDpiDns => "DNS-App",
        }
    }

    pub fn logical_key(self, zone_id: &str) -> String {
        match self {
            Self::GatewayDns => format!("dns_fw:gateway_dns:{zone_id}"),
            Self::ExternalDns => format!("dns_fw:external_dns:{zone_id}"),
            Self::ExternalDpiDns => format!("dns_fw:external_dpi_dns:{zone_id}"),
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

fn entry_is_owned(entry: &TrackedResource, live: &FirewallPolicy) -> bool {
    entry.marker.as_deref().map_or_else(
        || ManagedOwner::Edge.matches_name(&live.name),
        |m| is_owned_live(live, m),
    )
}

#[derive(Clone, Debug)]
struct DesiredPolicy {
    logical_key: String,
    marker: String,
    src_zone_id: String,
    dst_zone_id: String,
    request: FirewallPolicyRequest,
    expected_ports: Option<BTreeSet<u16>>,
    expected_dpi_apps: Option<BTreeSet<u64>>,
}

impl DesiredPolicy {
    fn gateway_dns(zone: &FirewallZone, gateway_zone_id: &str) -> Self {
        let kind = PolicyKind::GatewayDns;
        let ports = [53u16];
        Self {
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
        }
    }

    fn external_dns(zone: &FirewallZone, external_zone_id: &str) -> Self {
        let kind = PolicyKind::ExternalDns;
        let ports = [53u16, 853u16];
        Self {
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
        }
    }

    fn external_dpi_dns(zone: &FirewallZone, external_zone_id: &str, app_ids: &[u64]) -> Self {
        let kind = PolicyKind::ExternalDpiDns;
        Self {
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
                },
                destination: FirewallPolicyEndpoint {
                    zone_id: external_zone_id.to_owned(),
                    traffic_filter: Some(json!({
                        "type": "APPLICATION",
                        "applicationFilter": {
                            "applicationIds": app_ids,
                        },
                    })),
                },
                ip_protocol_scope: FirewallIpProtocolScope {
                    ip_version: "IPV4_AND_IPV6".into(),
                    protocol_filter: None,
                },
                logging_enabled: true,
            },
            expected_ports: None,
            expected_dpi_apps: Some(app_ids.iter().copied().collect()),
        }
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
        },
        ip_protocol_scope: FirewallIpProtocolScope {
            ip_version: "IPV4_AND_IPV6".into(),
            protocol_filter: Some(json!({
                "type": "PRESET",
                "preset": {"name": "TCP_UDP"},
            })),
        },
        logging_enabled: true,
    }
}

/// Checks whether a live UniFi firewall policy semantically matches `want` so steady-state
/// passes perform zero writes regardless of benign controller JSON normalization.
fn policy_matches_desired(live: &FirewallPolicy, want: &DesiredPolicy) -> bool {
    if !live.enabled
        || live.name != want.request.name
        || live.description != want.request.description
        || !live.logging_enabled
        || !live.action.kind.eq_ignore_ascii_case("REJECT")
        || live.source.zone_id != want.src_zone_id
        || live.source.traffic_filter.as_ref().is_some_and(|v| !v.is_null())
        || live.destination.zone_id != want.dst_zone_id
        || !live
            .ip_protocol_scope
            .ip_version
            .eq_ignore_ascii_case("IPV4_AND_IPV6")
    {
        return false;
    }
    if live
        .connection_state_filter
        .as_ref()
        .is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
    {
        return false;
    }
    if let Some(sched) = live.schedule.as_ref().filter(|v| !v.is_null())
        && !sched["mode"]
            .as_str()
            .is_some_and(|m| m.eq_ignore_ascii_case("ALWAYS"))
    {
        return false;
    }

    if let Some(want_ports) = &want.expected_ports {
        let Some(proto) = live.ip_protocol_scope.protocol_filter.as_ref() else {
            return false;
        };
        if !proto["type"]
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case("PRESET"))
            || !proto["preset"]["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("TCP_UDP"))
        {
            return false;
        }
        let Some(tf) = live.destination.traffic_filter.as_ref() else {
            return false;
        };
        if !tf["type"]
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case("PORT"))
        {
            return false;
        }
        let pf = &tf["portFilter"];
        if !pf["type"]
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case("PORTS"))
            || pf["matchOpposite"].as_bool().unwrap_or(false)
        {
            return false;
        }
        let Some(items) = pf["items"].as_array() else {
            return false;
        };
        let mut live_ports = BTreeSet::new();
        for item in items {
            if !item["type"]
                .as_str()
                .is_some_and(|t| t.eq_ignore_ascii_case("PORT_NUMBER"))
            {
                return false;
            }
            let Some(port) = item["value"].as_u64().and_then(|v| u16::try_from(v).ok()) else {
                return false;
            };
            live_ports.insert(port);
        }
        if &live_ports != want_ports {
            return false;
        }
    }

    if let Some(want_apps) = &want.expected_dpi_apps {
        if live
            .ip_protocol_scope
            .protocol_filter
            .as_ref()
            .is_some_and(|v| !v.is_null())
        {
            return false;
        }
        let Some(tf) = live.destination.traffic_filter.as_ref() else {
            return false;
        };
        if !tf["type"]
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case("APPLICATION"))
        {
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
        if &live_apps != want_apps {
            return false;
        }
    }

    true
}

/// Whether `p` is an enabled zone-wide or per-network catch-all deny (`Block All`):
/// `enabled`, `BLOCK`/`REJECT`, all connection states, no destination traffic filter, no protocol
/// filter, and source either unconstrained (`None`) or `NETWORK`-scoped (not a single host/MAC).
fn is_broad_deny(p: &FirewallPolicy) -> bool {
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
    match p.source.traffic_filter.as_ref().filter(|v| !v.is_null()) {
        None => true,
        Some(sf) => sf["type"]
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case("NETWORK")),
    }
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
        !managed_set.contains(id.as_str()) && policies_by_id.get(id).is_some_and(|p| is_broad_deny(p))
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
            !managed_set.contains(id.as_str()) && policies_by_id.get(id).is_some_and(|p| is_broad_deny(p))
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
            | code::UNAUTHORIZED
            | code::FORBIDDEN
            | code::TLS_UNTRUSTED
    )
}

fn encode_json<T: serde::Serialize>(what: &str, v: &T) -> Result<Value, ControllerError> {
    serde_json::to_value(v).map_err(|e| ControllerError::new(code::INVALID, format!("encode {what}: {e}")))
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
    let reply = client.call(method, path, body, MAX_SMALL).await?;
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
) -> Result<(), ControllerError> {
    let Some(fresh) = list_firewall_policies(client, integration_site_id).await? else {
        return Err(ControllerError::new(
            code::NOT_FOUND,
            "firewall policy endpoint became unavailable mid-pass",
        ));
    };
    *live_by_id = fresh.into_iter().map(|p| (p.id.clone(), p)).collect();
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

/// Reconciles managed UniFi Zone-Based Firewall DNS/DoT/DoH block policies for one site.
///
/// `existing_tracked` holds the `ResourceKind::FirewallPolicy` entries currently recorded for
/// `legacy_site_name` in `unifi-state.json`. Every mutating request calls `gate.may_write()`
/// immediately beforehand.
pub async fn reconcile(
    client: &ControllerClient,
    legacy_site_name: &str,
    existing_tracked: &[TrackedResource],
    gate: &dyn Gate,
) -> Outcome {
    let mut out = Outcome {
        tracked: existing_tracked.to_vec(),
        ..Default::default()
    };

    let integration_site_id = match resolve_integration_site_id(client, legacy_site_name).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            out.unsupported =
                Some("this UniFi controller does not expose Integration API v1 firewall policies".into());
            return out;
        }
        Err(e) => {
            out.error = Some(e);
            out.retry = true;
            return out;
        }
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
            out.unsupported = Some("this UniFi controller does not expose zone-based firewall zones".into());
            return out;
        }
        Err(e) => {
            out.error = Some(e);
            out.retry = true;
            return out;
        }
    };
    let mut zone_ids = BTreeSet::new();
    for (i, z) in zones.iter().enumerate() {
        if !is_object_id(&z.id) {
            out.error = Some(ControllerError::new(
                code::INCOMPATIBLE,
                format!("firewall zone {i} has an invalid id"),
            ));
            out.retry = true;
            return out;
        }
        if !zone_ids.insert(z.id.as_str()) {
            out.error = Some(ControllerError::new(
                code::INCOMPATIBLE,
                format!("firewall zone {} is listed twice", crate::diag::cap(&z.id)),
            ));
            out.retry = true;
            return out;
        }
    }

    let (Some(gateway), Some(external)) = (
        find_system_zone(&zones, "Gateway"),
        find_system_zone(&zones, "External"),
    ) else {
        out.unsupported = Some("this UniFi controller has no Gateway or External firewall zone".into());
        return out;
    };

    out.dpi_disabled = check_dpi_disabled(client, legacy_site_name).await;

    let mut live_policies = match list_firewall_policies(client, &integration_site_id).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            out.unsupported =
                Some("this UniFi controller does not expose Integration API v1 firewall policies".into());
            return out;
        }
        Err(e) => {
            out.error = Some(e);
            out.retry = true;
            return out;
        }
    };
    out.read_ok = true;

    let mut target_zones: Vec<&FirewallZone> = zones
        .iter()
        .filter(|z| z.id != gateway.id && z.id != external.id)
        .collect();
    target_zones.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

    // DPI lookup failures or missing app names never block deterministic port rules (A & B) and
    // never delete/weaken existing Rule C policies for active zones.
    let (dpi_app_ids, dpi_error) = if target_zones.is_empty() {
        (None, None)
    } else {
        match resolve_dpi_dns_app_ids(client).await {
            DpiLookup::Complete(ids) => (Some(ids), None),
            DpiLookup::Incomplete(err) => (None, Some(err)),
        }
    };

    // Reconcile deterministic Rules A & B across every zone first, then DPI Rule C.
    let mut desired: Vec<DesiredPolicy> = Vec::with_capacity(target_zones.len() * 3);
    for zone in &target_zones {
        desired.push(DesiredPolicy::gateway_dns(zone, &gateway.id));
        desired.push(DesiredPolicy::external_dns(zone, &external.id));
    }
    if let Some(ref ids) = dpi_app_ids {
        for zone in &target_zones {
            desired.push(DesiredPolicy::external_dpi_dns(zone, &external.id, ids));
        }
    }

    let mut tracked: Vec<TrackedResource> = existing_tracked
        .iter()
        .filter(|r| r.kind == ResourceKind::FirewallPolicy)
        .cloned()
        .collect();

    let mut live_by_id: BTreeMap<String, FirewallPolicy> =
        live_policies.iter().map(|p| (p.id.clone(), p.clone())).collect();
    tracked.retain_mut(|entry| {
        let Some(live) = live_by_id.get(&entry.unifi_id) else {
            return false;
        };
        entry.name = Some(live.name.clone());
        if !entry.released && !entry_is_owned(entry, live) {
            entry.released = true;
        }
        true
    });

    // Owned (non-released) policy IDs per `(src_zone_id, dst_zone_id)` in preferred order.
    let mut owned_by_pair: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut first_error: Option<ControllerError> = dpi_error;
    if first_error.is_some() {
        out.retry = true;
    }
    let mut aborted = false;
    let mut wrote_any = false;

    for want in &desired {
        if tracked
            .iter()
            .any(|t| t.logical_key == want.logical_key && t.released)
        {
            continue;
        }

        // Resolve existing tracked entry, or adopt an exact unique marker match (crash recovery).
        let existing_idx = match tracked
            .iter()
            .position(|t| t.logical_key == want.logical_key && !t.released)
        {
            Some(idx) => Some(idx),
            None => {
                let matches: Vec<&FirewallPolicy> = live_by_id
                    .values()
                    .filter(|p| !p.metadata.is_system_defined() && is_owned_live(p, &want.marker))
                    .collect();
                match matches.as_slice() {
                    [one] => {
                        tracked.push(TrackedResource {
                            logical_key: want.logical_key.clone(),
                            kind: ResourceKind::FirewallPolicy,
                            unifi_id: one.id.clone(),
                            name: Some(one.name.clone()),
                            site: Some(legacy_site_name.to_owned()),
                            marker: Some(want.marker.clone()),
                            released: false,
                            extra: BTreeMap::new(),
                        });
                        Some(tracked.len() - 1)
                    }
                    [] => None,
                    _ => {
                        first_error.get_or_insert_with(|| {
                            ControllerError::new(
                                code::INCOMPATIBLE,
                                format!(
                                    "multiple firewall policies carry marker [{}]; remove duplicates in UniFi",
                                    want.marker
                                ),
                            )
                        });
                        out.retry = true;
                        continue;
                    }
                }
            }
        };

        let managed_id = if let Some(idx) = existing_idx {
            let id = tracked[idx].unifi_id.clone();
            let needs_put = live_by_id
                .get(&id)
                .is_some_and(|live| !policy_matches_desired(live, want));
            if needs_put {
                // Re-check live ownership if earlier writes ran in this pass so we never
                // overwrite a policy an administrator took over mid-pass.
                if wrote_any {
                    if let Err(e) =
                        refresh_live_ownership(client, &integration_site_id, &mut live_by_id, &mut tracked)
                            .await
                    {
                        let abort = is_pass_abort_error(&e);
                        first_error.get_or_insert(e);
                        out.retry = true;
                        if abort {
                            aborted = true;
                            break;
                        }
                        continue;
                    }
                    if tracked[idx].released || !live_by_id.contains_key(&id) {
                        continue;
                    }
                }
                if live_by_id
                    .get(&id)
                    .is_some_and(|live| !policy_matches_desired(live, want))
                {
                    let body = match encode_json("firewall policy", &want.request) {
                        Ok(v) => v,
                        Err(e) => {
                            first_error.get_or_insert(e);
                            out.retry = true;
                            continue;
                        }
                    };
                    let path = firewall_policies_path(&integration_site_id, Some(&id));
                    match send_json(client, gate, Method::PUT, &path, Some(&body)).await {
                        Ok(v) => {
                            wrote_any = true;
                            if let Ok(updated) = serde_json::from_value::<FirewallPolicy>(v)
                                && updated.id == id
                            {
                                tracked[idx].name = Some(updated.name.clone());
                                live_by_id.insert(id.clone(), updated);
                            }
                        }
                        Err(e) => {
                            let abort = is_pass_abort_error(&e);
                            first_error.get_or_insert(e);
                            out.retry = true;
                            if abort {
                                aborted = true;
                                break;
                            }
                            continue;
                        }
                    }
                }
            }
            Some(id)
        } else {
            let body = match encode_json("firewall policy", &want.request) {
                Ok(v) => v,
                Err(e) => {
                    first_error.get_or_insert(e);
                    out.retry = true;
                    continue;
                }
            };
            let path = firewall_policies_path(&integration_site_id, None);
            match send_json(client, gate, Method::POST, &path, Some(&body)).await {
                Ok(v) => {
                    wrote_any = true;
                    match serde_json::from_value::<FirewallPolicy>(v) {
                        Ok(created) if is_object_id(&created.id) => {
                            let id = created.id.clone();
                            tracked.push(TrackedResource {
                                logical_key: want.logical_key.clone(),
                                kind: ResourceKind::FirewallPolicy,
                                unifi_id: id.clone(),
                                name: Some(created.name.clone()),
                                site: Some(legacy_site_name.to_owned()),
                                marker: Some(want.marker.clone()),
                                released: false,
                                extra: BTreeMap::new(),
                            });
                            live_by_id.insert(id.clone(), created);
                            Some(id)
                        }
                        _ => {
                            first_error.get_or_insert_with(|| {
                                ControllerError::new(
                                    code::INCOMPATIBLE,
                                    "firewall policy create reply had no valid id",
                                )
                            });
                            out.retry = true;
                            continue;
                        }
                    }
                }
                Err(e) => {
                    let abort = is_pass_abort_error(&e);
                    first_error.get_or_insert(e);
                    out.retry = true;
                    if abort {
                        aborted = true;
                        break;
                    }
                    continue;
                }
            }
        };

        if let Some(id) = managed_id {
            owned_by_pair
                .entry((want.src_zone_id.clone(), want.dst_zone_id.clone()))
                .or_default()
                .push(id);
        }
    }

    // When DPI lookup was incomplete, preserve existing tracked Rule C policies for active zones
    // out of the obsolete deletion sweep and keep them in ordering above Block All.
    let mut keep_keys: BTreeSet<String> = desired.iter().map(|d| d.logical_key.clone()).collect();
    if dpi_app_ids.is_none() {
        for zone in &target_zones {
            let key = PolicyKind::ExternalDpiDns.logical_key(&zone.id);
            if let Some(entry) = tracked.iter().find(|t| t.logical_key == key && !t.released) {
                owned_by_pair
                    .entry((zone.id.clone(), external.id.clone()))
                    .or_default()
                    .push(entry.unifi_id.clone());
            }
            keep_keys.insert(key);
        }
    }

    // Delete obsolete tracked policies (e.g. for a removed zone), re-verifying live ownership if
    // earlier mutations ran in this pass.
    if !aborted {
        let obsolete_ids: Vec<String> = tracked
            .iter()
            .filter(|t| !t.released && !keep_keys.contains(&t.logical_key))
            .map(|t| t.unifi_id.clone())
            .collect();
        for id in obsolete_ids {
            if wrote_any {
                if let Err(e) =
                    refresh_live_ownership(client, &integration_site_id, &mut live_by_id, &mut tracked).await
                {
                    let abort = is_pass_abort_error(&e);
                    first_error.get_or_insert(e);
                    out.retry = true;
                    if abort {
                        aborted = true;
                        break;
                    }
                    continue;
                }
                if tracked.iter().any(|t| t.unifi_id == id && t.released) {
                    continue;
                }
                if !live_by_id.contains_key(&id) {
                    tracked.retain(|t| t.unifi_id != id);
                    continue;
                }
            }
            let path = firewall_policies_path(&integration_site_id, Some(&id));
            match send_json(client, gate, Method::DELETE, &path, None).await {
                Ok(_) => {
                    wrote_any = true;
                    live_by_id.remove(&id);
                    tracked.retain(|t| t.unifi_id != id);
                }
                Err(e) if e.code == code::NOT_FOUND => {
                    live_by_id.remove(&id);
                    tracked.retain(|t| t.unifi_id != id);
                }
                Err(e) => {
                    let abort = is_pass_abort_error(&e);
                    first_error.get_or_insert(e);
                    out.retry = true;
                    if abort {
                        aborted = true;
                        break;
                    }
                }
            }
        }
    }

    // Enforce ordering per `(src_zone, dst_zone)` pair unless an auth/transport error aborted the
    // pass. Ordering failures (including 404 or missing owned IDs) are surfaced and retried.
    if !aborted {
        let policy_refs: BTreeMap<String, &FirewallPolicy> =
            live_by_id.iter().map(|(k, v)| (k.clone(), v)).collect();
        for ((src_zone, dst_zone), managed_ids) in &owned_by_pair {
            let path = firewall_policy_ordering_path(&integration_site_id, src_zone, dst_zone);
            let reply = match client.call(Method::GET, &path, None, MAX_META_BYTES).await {
                Ok(r) => r,
                Err(e) => {
                    let abort = is_pass_abort_error(&e);
                    first_error.get_or_insert(e);
                    out.retry = true;
                    if abort {
                        break;
                    }
                    continue;
                }
            };
            let env: FirewallPolicyOrderingEnvelope = match decode(&path, &reply) {
                Ok(v) => v,
                Err(e) => {
                    first_error.get_or_insert(e);
                    out.retry = true;
                    continue;
                }
            };
            let planned = match plan_ordering(&env.ordered_firewall_policy_ids, managed_ids, &policy_refs) {
                Ok(p) => p,
                Err(e) => {
                    first_error.get_or_insert(e);
                    out.retry = true;
                    continue;
                }
            };
            if let Some(new_order) = planned {
                let body = match encode_json(
                    "policy ordering",
                    &FirewallPolicyOrderingEnvelope {
                        ordered_firewall_policy_ids: new_order,
                    },
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        first_error.get_or_insert(e);
                        out.retry = true;
                        continue;
                    }
                };
                if let Err(e) = send_json(client, gate, Method::PUT, &path, Some(&body)).await {
                    let abort = is_pass_abort_error(&e);
                    first_error.get_or_insert(e);
                    out.retry = true;
                    if abort {
                        break;
                    }
                    continue;
                }
                wrote_any = true;
            }
        }
    }

    if wrote_any && let Ok(Some(refreshed)) = list_firewall_policies(client, &integration_site_id).await {
        live_policies = refreshed;
    } else {
        live_policies = live_by_id.into_values().collect();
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
    out.untracked = find_untracked_resources(ManagedOwner::Edge, &[], &live_resources, &tracked);
    out.tracked = tracked;
    out.error = first_error;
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
            },
            destination: FirewallPolicyEndpoint {
                zone_id: "zone-external".into(),
                traffic_filter: has_dst_filter.then(|| json!({"type": "IP"})),
            },
            ip_protocol_scope: FirewallIpProtocolScope {
                ip_version: "IPV4_AND_IPV6".into(),
                protocol_filter: has_proto_filter
                    .then(|| json!({"type": "PRESET", "preset": {"name": "TCP_UDP"}})),
            },
            connection_state_filter: None,
            schedule: None,
            logging_enabled: true,
            metadata: picket_unifi::api::IntegrationMetadata {
                origin: "USER_DEFINED".into(),
            },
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
