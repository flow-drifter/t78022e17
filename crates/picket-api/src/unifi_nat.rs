//! DNS redirection and destination access per UniFi network (#729).
//!
//! A network with a DNS profile has its port-53 traffic redirected to Picket: the edge keeps one
//! network-scoped DNAT rule per address family in UniFi, owned by Picket, and its helper
//! verifies that every query reaches Picket. Unassigned networks get no DNAT rule and fail closed
//! under Picket's zone-wide UniFi DNS/DoT/DoH block firewall policies.
//!
//! The edge's settings name a UniFi network by its controller id ([`NetworkPolicy`]) and say,
//! independently:
//!
//! - **IPv6 DNS** ([`Ipv6Dns`]): redirect it as IPv4 is, or reject it at the gateway, so a client
//!   can't skip Picket over IPv6;
//! - **destination access** ([`crate::edge_config::FwMode`]): `off`, `monitor` or `enforce`.
//!
//! Core gives the edge both as one [`AppliedNetwork`] per network.
//!
//! Status flows two ways. The edge reports each network's families
//! ([`NetworkStatus`], heartbeat `unifi_networks`): the interface that carries it (verified
//! local ingress, never a controller location), what its helper proved of DNS interception and
//! destination enforcement, and the listener a redirect must reach. Core turns that listener into
//! the edge's [`NatIntent`]s for its own controller (`requests.controller_nat`), and the edge
//! reports each one's [`NatResult`] (`applied.controller_nat`). Neither report alone is proof of
//! protection: a NAT rule UniFi accepted proves nothing until the helper's walk of the kernel's
//! nat table shows every query reaching the listener.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::edge_config::{FwGranularity, FwMode, NetworkFirewall, OnFull};
use crate::unifi::ControllerError;

/// Most network policies one edge carries.
pub const MAX_NETWORK_POLICIES: usize = crate::edge_limits::FIREWALL_INTERFACES;
/// Most networks of one edge that have a DNS profile of their own, each redirected: what the
/// helper checks.
pub const MAX_REDIRECTED_NETWORKS: usize = crate::edge_limits::FIREWALL_INTERFACES;
/// Most networks an edge's config names: those with a policy and those redirected.
pub const MAX_APPLIED_NETWORKS: usize = MAX_NETWORK_POLICIES + MAX_REDIRECTED_NETWORKS;
/// Most NAT intents one manifest carries: at most two families of each redirected network.
pub const MAX_NAT_INTENTS: usize = 2 * MAX_REDIRECTED_NETWORKS;
/// Most rules Picket created that one manifest lists ([`NatRule`]), and one report carries.
pub const MAX_NAT_RULES: usize = 512;
/// Most conflicting administrator NAT rule ids reported per intent in [`NatResult::conflicts`].
pub const MAX_NAT_CONFLICTS: usize = 16;
/// The port DNS clients send to; the only destination port the managed rule matches.
pub const DNS_PORT: u16 = 53;
/// Colon-terminated prefix carried by every Edge-owned DNS redirect rule description.
pub const NAT_DESCRIPTION_PREFIX_COLON: &str = "PicketEdge:DNS:";

/// Builds a predictable Edge-owned DNS redirect description (`PicketEdge:DNS:<name>:IPv4` or
/// `:IPv6`) fitting within UniFi's 32-character UI limit.
pub fn nat_description(network_name: Option<&str>, family: Family) -> String {
    let fam = match family {
        Family::Ipv4 => "IPv4",
        Family::Ipv6 => "IPv6",
    };
    let suffix = format!(":{fam}");
    let budget = 32usize.saturating_sub(NAT_DESCRIPTION_PREFIX_COLON.len() + suffix.len());
    let cleaned: String = network_name
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control() && *c != ':')
        .collect::<String>()
        .trim()
        .to_owned();
    let label = if cleaned.is_empty() {
        "Network"
    } else {
        cleaned.as_str()
    };
    let trimmed: String = label.chars().take(budget).collect();
    let trimmed = trimmed.trim_end();
    let final_label = if trimmed.is_empty() { "Network" } else { trimmed };
    format!("{NAT_DESCRIPTION_PREFIX_COLON}{final_label}{suffix}")
}

/// What happens to a network's IPv6 DNS while its IPv4 DNS is redirected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Dns {
    /// The helper rejects IPv6 port-53 traffic on the network (no IPv6 redirect needed).
    #[default]
    Reject,
    /// IPv6 port-53 traffic is redirected too; without an IPv6 gateway address on the network,
    /// coverage stays incomplete and is reported so.
    Redirect,
}

/// One UniFi network's IPv6 DNS and destination firewall policy in an edge's settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    /// The network's controller id (`_id`): a rename keeps the policy.
    pub network: String,
    /// What happens to its IPv6 DNS while the network has a DNS profile.
    #[serde(default)]
    pub ipv6: Ipv6Dns,
    /// Destination access: whether DNS answers open the network's UniFi block.
    #[serde(default = "destination_off")]
    pub destination: FwMode,
    /// Admit destination firewall entries from DNS answers on this network.
    #[serde(default = "default_add_entries")]
    pub add_entries: bool,
    /// Requesting-device (`per_device`) or gateway-wide (`global`) destination firewall scope.
    #[serde(default)]
    pub granularity: FwGranularity,
    /// Behaviour when the destination firewall set is full (`reply_anyway` or `servfail`).
    #[serde(default)]
    pub on_full: OnFull,
    /// Wait for firewall acknowledgement before answering under `enforce`.
    #[serde(default)]
    pub confirm_before_answer: bool,
}

fn destination_off() -> FwMode {
    FwMode::Off
}

fn default_add_entries() -> bool {
    true
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            network: String::new(),
            ipv6: Ipv6Dns::Reject,
            destination: FwMode::Off,
            add_entries: true,
            granularity: FwGranularity::PerDevice,
            on_full: OnFull::ReplyAnyway,
            confirm_before_answer: false,
        }
    }
}

impl DnsState {
    /// Whether every query the network's redirect is meant for is proven to reach the listener.
    pub fn redirected(self) -> bool {
        matches!(self, DnsState::Redirect | DnsState::RedirectAfterSignIn)
    }
}

impl NetworkPolicy {
    /// Whether it says no more than having no policy does.
    pub fn is_default(&self) -> bool {
        self.ipv6 == Ipv6Dns::Reject
            && self.destination == FwMode::Off
            && self.add_entries
            && self.granularity == FwGranularity::PerDevice
            && self.on_full == OnFull::ReplyAnyway
            && !self.confirm_before_answer
    }
}

/// One UniFi network as its edge applies it: what core renders from the network's DNS profile and
/// the edge's [`NetworkPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AppliedNetwork {
    /// The network's controller id (`_id`).
    pub network: String,
    /// Its port-53 traffic goes to Picket: it has a DNS profile.
    #[serde(default)]
    pub redirect: bool,
    #[serde(default)]
    pub ipv6: Ipv6Dns,
    #[serde(default = "destination_off")]
    pub destination: FwMode,
    #[serde(default = "default_add_entries")]
    pub add_entries: bool,
    #[serde(default)]
    pub granularity: FwGranularity,
    #[serde(default)]
    pub on_full: OnFull,
    #[serde(default)]
    pub confirm_before_answer: bool,
}

impl Default for AppliedNetwork {
    fn default() -> Self {
        NetworkPolicy::default().into()
    }
}

impl From<NetworkPolicy> for AppliedNetwork {
    fn from(p: NetworkPolicy) -> Self {
        Self {
            network: p.network,
            redirect: false,
            ipv6: p.ipv6,
            destination: p.destination,
            add_entries: p.add_entries,
            granularity: p.granularity,
            on_full: p.on_full,
            confirm_before_answer: p.confirm_before_answer,
        }
    }
}

impl AppliedNetwork {
    /// Effective destination-firewall settings for this network, combining its per-network policy
    /// with the global `firewall.grace_s`.
    pub fn firewall(&self, grace_s: u32) -> NetworkFirewall {
        NetworkFirewall {
            add_entries: self.add_entries,
            granularity: self.granularity,
            grace_s,
            on_full: self.on_full,
            confirm_before_answer: self.confirm_before_answer,
        }
    }
    /// Whether it asks anything of the edge's helper.
    pub fn needs_helper(&self) -> bool {
        self.redirect || self.destination != FwMode::Off
    }

    /// The families whose DNS is redirected: none without a redirect, else IPv4, and IPv6 when
    /// asked for.
    pub fn redirected(&self) -> &'static [Family] {
        match (self.redirect, self.ipv6) {
            (false, _) => &[],
            (true, Ipv6Dns::Reject) => &[Family::Ipv4],
            (true, Ipv6Dns::Redirect) => &[Family::Ipv4, Family::Ipv6],
        }
    }
}

/// An address family.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    #[default]
    Ipv4,
    Ipv6,
}

impl Family {
    pub const BOTH: [Family; 2] = [Family::Ipv4, Family::Ipv6];

    pub fn as_str(self) -> &'static str {
        match self {
            Family::Ipv4 => "ipv4",
            Family::Ipv6 => "ipv6",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::BOTH.into_iter().find(|f| f.as_str() == s)
    }

    pub fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(_) => Family::Ipv4,
            IpAddr::V6(_) => Family::Ipv6,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The edge's report (heartbeat `unifi_networks`)

/// How one family of a network's DNS is intercepted, as the edge's helper proved it on its last
/// pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnsState {
    /// The network isn't redirected.
    #[default]
    Off,
    /// Every port-53 query is proven to reach the listener.
    Redirect,
    /// As `redirect`, except for guests who haven't signed in at UniFi's hotspot portal: UniFi's
    /// own resolver answers them (`reason`).
    RedirectAfterSignIn,
    /// Every IPv6 port-53 query is proven to meet Picket's reject.
    Reject,
    /// None of these is proven (a missing or wrong rule, or a table or address read that failed:
    /// `reason`).
    Missing,
    /// Nothing can be checked: no helper, no verified ingress, or no assignment.
    Unavailable,
}

/// One family of a network's destination access, as the edge's helper found it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DestinationState {
    #[default]
    Off,
    /// Enforce: Picket's jump sits directly above a verified UniFi block; DNS answers open
    /// destinations. Monitor: misses are counted above a verified block, nothing is opened.
    Active,
    /// Nothing refuses the network's traffic: UniFi decides, Picket opens nothing.
    NoBlock,
    /// The last policy refuses only some connection states.
    Partial,
    /// No verified place (`reason`): never reported as protection.
    Unavailable,
}

/// One family of one network on an edge.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FamilyStatus {
    pub family: Family,
    pub dns: DnsState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_reason: Option<String>,
    /// The address and port a redirect of this family must reach: the bound `dns` listener at
    /// the network's gateway address, once a probe over UDP and TCP there was answered. `None` while none is proven
    /// there; core then keeps the target it had.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
    pub destination: DestinationState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_reason: Option<String>,
}

/// One network of an edge, as the edge applies it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NetworkStatus {
    pub network: String,
    /// The controller generation of the assignment the edge resolved the network from: core
    /// takes a redirect target only from a report under the generation in force.
    pub generation: String,
    pub redirect: bool,
    pub ipv6: Ipv6Dns,
    pub destination: FwMode,
    /// The interface carrying the network: the one link holding its gateway address, from a
    /// fresh interface read. `None` with `ingress_reason`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingress_reason: Option<String>,
    pub families: Vec<FamilyStatus>,
}

// ---------------------------------------------------------------------------------------------
// The edge's controller NAT work: core → edge (`requests.controller_nat`,
// `requests.controller_nat_rules`), answered in `applied.controller_nat` and
// `applied.controller_nat_rules`

/// One NAT rule core asks an edge to keep on its controller.
/// Nothing is removed because an intent is missing: core asks for each removal explicitly
/// ([`NatRule::remove`]), so a manifest that is cut short or out of date never removes a rule.
/// Core keeps listing a network's intents while the edge is unreachable, so an outage
/// leaves the redirect in place and queries fail closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NatIntent {
    /// Stable per edge, network and family ([`nat_key`]); compares for
    /// equality only.
    pub key: String,
    /// The controller generation core made the intent under. The edge acts on it only while its
    /// config is of the same generation.
    pub generation: String,
    /// The edge whose network it is.
    pub edge: String,
    /// The network's `_id`: the rule's ingress.
    pub network: String,
    /// The network's display name from the latest complete read (used only for the human-readable
    /// `PicketEdge:DNS:<name>:IPv4` description; identity is always `network` + `family`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
    pub family: Family,
    /// Where port-53 traffic goes: the listener the edge proved under this
    /// generation, at one of the network's gateway addresses in the edge's latest read. `None`
    /// while there is none: a rule Picket owns stays as it is, and none is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
}

/// The key of the intent for `edge`'s `network` in `family`: 32 hex digits.
pub fn nat_key(edge: &str, network: &str, family: Family) -> String {
    let id = crate::ids::object_id(format!("nat\n{edge}\n{network}\n{}", family.as_str()).as_bytes());
    id.chars().take(32).collect()
}

/// Whether `s` is a rule marker: 16 lowercase hex digits.
pub fn is_marker(s: &str) -> bool {
    crate::ids::is_id64(s)
}

/// Where a rule Picket created stands, as its edge last found it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleState {
    /// Listed under its recorded id with Picket's description prefix and the recorded network and
    /// family, under the generation in force: Picket may change or remove it. Right after a write
    /// the id and prefix are enough, until the next pass.
    #[default]
    Owned,
    /// A create was sent (or is about to be) and no rule that matches it is listed yet.
    Creating,
    /// Gone: removed by Picket, or by someone else, and read back as gone under the generation
    /// it was proven in. Core forgets it.
    Removed,
    /// Recorded under another controller generation, so it may be on another controller, a create
    /// without an id that several rules match, or a rule to remove whose target isn't known. Picket
    /// can't prove it safe to remove; a person must do it.
    Unproven,
    /// Listed under its id, but changed outside Picket: without the prefix, for another network or
    /// family or, when it was to be removed, with another filter or target. Picket leaves it to
    /// the administrator.
    Released,
    /// The controller's site isn't read now, or its NAT rules couldn't be: as it was.
    Unknown,
}

/// Picket's record of a NAT rule it created. The rule on the controller is Picket's while it has
/// the recorded id, network and family and Picket's description prefix, under the recorded
/// generation; the marker only names the record. Core keeps every one until its edge reads it back
/// as gone or a person dismisses it, and lists each to the edge whose controller it is on, so a
/// lost `state.json` orphans none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NatRule {
    /// 16 hex digits ([`is_marker`]), random per create: the record's key in core and in
    /// `state.json`. The controller never sees it.
    pub marker: String,
    /// The intent it was made for.
    pub key: String,
    /// The controller generation that last proved it.
    pub generation: String,
    /// The edge, network and family of its intent.
    pub edge: String,
    pub network: String,
    pub family: Family,
    /// The controller's id of the rule, once known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// The translation target (`ip:port`) written or last verified for this rule: persisted as
    /// typed ownership evidence for lost-create recovery and cleanup verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
    /// Core → edge: no intent wants it any more; remove it once proven Picket's.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub remove: bool,
    /// Edge → core: where it stands.
    pub state: RuleState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ControllerError>,
    /// Unix seconds of the pass that found this.
    pub at: i64,
}

impl NatRule {
    /// Whether `self` and `other` report the same rule state, ignoring the pass timestamp (`at`).
    pub fn same_state(&self, other: &Self) -> bool {
        let Self {
            marker,
            key,
            generation,
            edge,
            network,
            family,
            rule_id,
            target,
            remove,
            state,
            error,
            at: _,
        } = self;
        *marker == other.marker
            && *key == other.key
            && *generation == other.generation
            && *edge == other.edge
            && *network == other.network
            && *family == other.family
            && *rule_id == other.rule_id
            && *target == other.target
            && *remove == other.remove
            && *state == other.state
            && *error == other.error
    }
}

/// `POST /v1/unifi/nat-gone`: what `picket-edge cleanup-unifi` read back as gone. The edge is
/// stopped by then, so no heartbeat can say it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoneRules {
    /// The id of the site whose NAT rules were read: core takes no other than its snapshot's.
    pub site: String,
    /// By marker, each [`RuleState::Removed`]; core ignores any other.
    pub rules: BTreeMap<String, NatRule>,
}

/// Core's answer to [`GoneRules`] (`200`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoneRulesAck {
    /// The edge's rules core still lists.
    pub left: u32,
}

/// How far an intent got on the controller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NatState {
    /// Picket's rule is in place and a read-back shows exactly the wanted rule.
    Verified,
    /// The controller accepted a write; its read-back doesn't show it (yet).
    Accepted,
    /// The rule isn't created yet: core has still to record its marker.
    Missing,
    /// An administrator's rule also redirects or excludes the network's port-53 traffic
    /// (`conflicts`): Picket writes nothing, and its own rule, if any, stays.
    Conflict,
    /// The controller has no NAT endpoint this release can read.
    Unsupported,
    /// No target yet (no proven listener): nothing created, an owned rule left as it is.
    NoTarget,
    /// A step failed (`error`); retried.
    #[default]
    Failed,
    /// A rule Picket created that no intent wants any more is still on the controller, or may
    /// be (unproven under this controller, or released to an administrator): `error` says why
    /// and what to do.
    CleanupPending,
}

/// Outcome of repairing an unexpected DNS redirect gap (distinguished from planned changes).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NatRepair {
    /// Controller generation under which this repair gap was detected.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub generation: String,
    /// When the unexpected gap was first detected (RFC 3339 UTC).
    pub detected_at: String,
    /// When controller read-back, gateway TCP/UDP coverage and UniFi firewall order were all
    /// verified again (RFC 3339 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    /// Earliest time DNS protection may have been missing (RFC 3339 UTC), set when gateway
    /// firewall coverage was not verified uninterrupted across the gap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unprotected_from: Option<String>,
    /// Time protection was verified restored after confirmed or possible DNS exposure (RFC 3339 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protected_at: Option<String>,
    /// True only when UniFi gateway `:53` firewall policies and ordering held uninterrupted
    /// across the gap.
    pub uninterrupted_protection: bool,
    /// True when controller read-back, gateway helper TCP/UDP coverage and UniFi firewall order
    /// are all confirmed for this network and family.
    pub fully_verified: bool,
}

/// The edge's answer for one intent; core adds one per rule still to clean up.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NatResult {
    /// Exact listener checked by this pass. A different target needs new verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
    pub state: NatState,
    /// The intent's key and the generation it was answered under.
    pub key: String,
    pub generation: String,
    pub family: Family,
    /// The UniFi network id of the intent, when reported by the edge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Predictable description of the managed redirect rule (`PicketEdge:DNS:<name>:IPv4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_description: Option<String>,
    /// The controller id of the rule Picket owns under this key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Internal tracking key for this rule (used to dismiss unproven/released rules).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    /// Administrators' rules on the same traffic, by id.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<String>,
    /// Picket's own rule differed from what is wanted (edited outside Picket, or a new listener
    /// target) and needed an update in place on this pass; `error` says if the write failed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub drift: bool,
    /// Present when an unexpected gap was detected or repaired for this network and family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repaired: Option<NatRepair>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ControllerError>,
    /// Unix seconds of the pass that found this.
    pub at: i64,
}

impl NatResult {
    /// Whether `self` and `other` report the same outcome, ignoring the pass timestamp (`at`).
    pub fn same_outcome(&self, other: &Self) -> bool {
        let Self {
            target,
            state,
            key,
            generation,
            family,
            network,
            rule_description,
            rule_id,
            marker,
            conflicts,
            drift,
            repaired,
            error,
            at: _,
        } = self;
        *target == other.target
            && *state == other.state
            && *key == other.key
            && *generation == other.generation
            && *family == other.family
            && *network == other.network
            && *rule_description == other.rule_description
            && *rule_id == other.rule_id
            && *marker == other.marker
            && *conflicts == other.conflicts
            && *drift == other.drift
            && *repaired == other.repaired
            && *error == other.error
    }
}

/// Whether two maps of [`NatResult`] report different outcomes (ignoring `at`).
pub fn nat_results_changed(prev: &BTreeMap<String, NatResult>, next: &BTreeMap<String, NatResult>) -> bool {
    prev.len() != next.len()
        || prev
            .iter()
            .zip(next.iter())
            .any(|((pk, pv), (nk, nv))| pk != nk || !pv.same_outcome(nv))
}

/// Whether two maps of [`NatRule`] report different rule states (ignoring `at`).
pub fn nat_rules_changed(prev: &BTreeMap<String, NatRule>, next: &BTreeMap<String, NatRule>) -> bool {
    prev.len() != next.len()
        || prev
            .iter()
            .zip(next.iter())
            .any(|((pk, pv), (nk, nv))| pk != nk || !pv.same_state(nv))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_defaults_to_off() {
        let p: NetworkPolicy = serde_json::from_str(r#"{"network":"n1"}"#).unwrap();
        assert_eq!(p.destination, FwMode::Off);
        assert_eq!(p.ipv6, Ipv6Dns::Reject);
        assert!(p.is_default());
        let applied = AppliedNetwork::from(p);
        assert!(!applied.needs_helper());
        assert!(applied.redirected().is_empty());
        assert!(serde_json::from_str::<NetworkPolicy>(r#"{"network":"n1","redirect":true}"#).is_err());
    }

    #[test]
    fn keys_are_stable_and_distinct() {
        let a = nat_key("e1", "n1", Family::Ipv4);
        assert_eq!(a, nat_key("e1", "n1", Family::Ipv4));
        assert_eq!(a.len(), 32);
        assert_ne!(a, nat_key("e1", "n1", Family::Ipv6));
        assert_ne!(a, nat_key("e2", "n1", Family::Ipv4));
        assert_ne!(a, nat_key("e1", "n2", Family::Ipv4));
        assert!(crate::unifi::is_object_id(&a));
        assert!(is_marker("0123456789abcdef"));
        assert!(!is_marker("0123456789ABCDEF"));
        assert!(!is_marker("0123"));
    }

    #[test]
    fn nat_change_helpers_ignore_timestamps_and_detect_state_changes() {
        let mut a = std::collections::BTreeMap::new();
        a.insert(
            "k4".to_owned(),
            NatResult {
                state: NatState::Missing,
                key: "k4".into(),
                at: 100,
                ..Default::default()
            },
        );
        let mut b = a.clone();
        b.get_mut("k4").unwrap().at = 200;
        assert!(!nat_results_changed(&a, &b));

        b.get_mut("k4").unwrap().state = NatState::Verified;
        assert!(nat_results_changed(&a, &b));

        let mut ra = std::collections::BTreeMap::new();
        ra.insert(
            "0123456789abcdef".to_owned(),
            NatRule {
                marker: "0123456789abcdef".into(),
                state: RuleState::Creating,
                at: 100,
                ..Default::default()
            },
        );
        let mut rb = ra.clone();
        rb.get_mut("0123456789abcdef").unwrap().at = 200;
        assert!(!nat_rules_changed(&ra, &rb));

        rb.get_mut("0123456789abcdef").unwrap().state = RuleState::Owned;
        assert!(nat_rules_changed(&ra, &rb));
    }
}
