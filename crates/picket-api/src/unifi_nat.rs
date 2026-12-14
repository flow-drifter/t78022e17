//! DNS redirection and destination access per UniFi network (#729).
//!
//! An integrated edge's settings name each UniFi network by its controller id
//! ([`NetworkPolicy`]) and say, independently:
//!
//! - **DNS redirection** ([`RedirectMode`]): `off`, `check` (the edge's helper verifies that every
//!   port-53 query on the network reaches Picket, and the designated edge reads the controller's
//!   NAT rules, writing nothing) or `manage` (the designated edge also keeps one network-scoped
//!   port-53 DNAT rule per address family in UniFi, owned by Picket);
//! - **IPv6 DNS** ([`Ipv6Dns`]): redirect it as IPv4 is, or reject it at the gateway, so a client
//!   can't skip Picket over IPv6;
//! - **destination access** ([`crate::edge_config::FwMode`]): `off`, `monitor` or `enforce`.
//!
//! Every field defaults to off: a network nobody configured is left to UniFi.
//!
//! Status flows two ways. The integrated edge reports each network's families
//! ([`NetworkStatus`], heartbeat `unifi_networks`): the interface that carries it (verified
//! local ingress, never a controller location), what its helper proved of DNS interception and
//! destination enforcement, and the listener a redirect must reach. Core turns that listener into
//! the designated edge's [`NatIntent`]s (`requests.controller_nat`), and the designated edge
//! reports each one's [`NatResult`] (`applied.controller_nat`). Neither report alone is proof of
//! protection: a NAT rule UniFi accepted proves nothing until the helper's walk of the kernel's
//! nat table shows every query reaching the listener.

use std::net::{IpAddr, SocketAddr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::edge_config::FwMode;
use crate::unifi::ControllerError;

/// Most network policies one edge carries.
pub const MAX_NETWORK_POLICIES: usize = crate::edge_limits::FIREWALL_INTERFACES;
/// Most NAT intents one manifest carries: every redirected family of every integrated edge's
/// policies together (core refuses a config with more).
pub const MAX_NAT_INTENTS: usize = 256;
/// Most rules Picket created that one manifest lists ([`NatRule`]), and one report carries.
pub const MAX_NAT_RULES: usize = 512;
/// The port DNS clients send to; the only destination port the managed rule matches.
pub const DNS_PORT: u16 = 53;
/// The description prefix of a NAT rule Picket creates. A label only: Picket owns a rule by the
/// id it recorded when it created it, never by its name.
pub const NAT_DESCRIPTION_PREFIX: &str = "Picket DNS redirect";

/// How Picket handles a network's port-53 traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RedirectMode {
    /// Not checked, not changed.
    #[default]
    Off,
    /// Verified, read-only: the edge proves coverage from the gateway's nat table and the
    /// designated edge reports matching or conflicting controller rules. Nothing is written.
    Check,
    /// Verified, and Picket keeps its own network-scoped DNAT rule per family in UniFi.
    Manage,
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

/// One UniFi network's DNS redirection and destination access on an integrated edge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    /// The network's controller id (`_id`): a rename keeps the policy.
    pub network: String,
    #[serde(default)]
    pub redirect: RedirectMode,
    #[serde(default)]
    pub ipv6: Ipv6Dns,
    /// Destination access: whether DNS answers open the network's UniFi block.
    #[serde(default = "destination_off")]
    pub destination: FwMode,
}

fn destination_off() -> FwMode {
    FwMode::Off
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            network: String::new(),
            redirect: RedirectMode::Off,
            ipv6: Ipv6Dns::Reject,
            destination: FwMode::Off,
        }
    }
}

impl NetworkPolicy {
    /// Whether the policy asks anything of the edge's helper.
    pub fn needs_helper(&self) -> bool {
        self.redirect != RedirectMode::Off || self.destination != FwMode::Off
    }

    /// The families whose DNS is redirected (IPv4 always; IPv6 when asked for).
    pub fn redirected(&self) -> &'static [Family] {
        match self.ipv6 {
            Ipv6Dns::Reject => &[Family::Ipv4],
            Ipv6Dns::Redirect => &[Family::Ipv4, Family::Ipv6],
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
// The integrated edge's report (heartbeat `unifi_networks`)

/// How one family of a network's DNS is intercepted, as the edge's helper proved it on its last
/// pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnsState {
    /// Redirection is off for the network (IPv6 with `reject` reports `reject` instead).
    #[default]
    Off,
    /// Every port-53 query is proven to reach the listener.
    Redirect,
    /// Every IPv6 port-53 query is proven to meet Picket's reject.
    Reject,
    /// Neither is proven (a missing or wrong rule, or a table or address read that failed:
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

/// One family of one network on an integrated edge.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FamilyStatus {
    pub family: Family,
    pub dns: DnsState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_reason: Option<String>,
    /// The address and port a redirect of this family must reach: the bound `dns` listener at
    /// the network's gateway address (a wildcard listener) or at its own address, once a probe
    /// over UDP and TCP to that address and port was answered. `None` while none is proven
    /// there; core then keeps the target it had.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
    pub destination: DestinationState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_reason: Option<String>,
}

/// One network policy of an integrated edge, as the edge applies it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NetworkStatus {
    pub network: String,
    /// The controller generation of the assignment the edge resolved the network from: core
    /// takes a redirect target only from a report under the generation in force.
    pub generation: String,
    pub redirect: RedirectMode,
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
// The designated edge's controller NAT work: core → edge (`requests.controller_nat`,
// `requests.controller_nat_rules`), answered in `applied.controller_nat` and
// `applied.controller_nat_rules`

/// One NAT rule core asks the designated edge to keep (`manage`) or to look for (`check`).
/// Nothing is removed because an intent is missing: core asks for each removal explicitly
/// ([`NatRule::remove`]), so a manifest that is cut short or out of date never removes a rule.
/// Core keeps listing a policy's intents while the integrated edge is unreachable, so an outage
/// leaves the redirect in place and queries fail closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NatIntent {
    /// Stable per integrated edge, site, network and family ([`nat_key`]); compares for
    /// equality only.
    pub key: String,
    /// The controller generation core made the intent under. The designated edge acts on it only
    /// while its config is of the same generation.
    pub generation: String,
    /// The integrated edge whose network it is.
    pub edge: String,
    /// The site's `_id`.
    pub site: String,
    /// The network's `_id`: the rule's ingress.
    pub network: String,
    pub family: Family,
    /// `check` or `manage`.
    pub mode: RedirectMode,
    /// Where port-53 traffic goes: the listener the integrated edge proved under this
    /// generation, at one of the network's gateway addresses in the site's latest read. `None`
    /// while there is none: a rule Picket owns stays as it is, and none is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
}

/// The key of the intent for `edge`'s `network` of `site` in `family`: 32 hex digits.
pub fn nat_key(edge: &str, site: &str, network: &str, family: Family) -> String {
    let id = crate::ids::object_id(format!("nat\n{edge}\n{site}\n{network}\n{}", family.as_str()).as_bytes());
    id.chars().take(32).collect()
}

/// Whether `s` is a rule marker: 16 lowercase hex digits.
pub fn is_marker(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Where a rule Picket created stands, as the designated edge last found it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleState {
    /// Listed under its id with Picket's marker in its description, under the generation in
    /// force: Picket may change or remove it.
    #[default]
    Owned,
    /// A create was sent (or is about to be) and no rule with the marker is listed yet.
    Creating,
    /// Gone: removed by Picket, or by someone else, and read back as gone under the generation
    /// it was proven in. Core forgets it.
    Removed,
    /// Proven under another controller generation and not found under this one: it may still
    /// be on the controller that generation reached. Picket can't remove it; a person must.
    Unproven,
    /// Listed under its id without Picket's marker: changed outside Picket. Picket treats it as
    /// an administrator's rule and never touches it again.
    Released,
    /// Its site isn't read now, or its NAT rules couldn't be: as it was.
    Unknown,
}

/// A NAT rule Picket created, by the random marker its description carries: the proof, with
/// its id, that it is Picket's. Core keeps every one until the designated edge reads it back as
/// gone or a person dismisses it, and lists them all to the designated edge, so neither a new
/// designated edge nor a lost `state.json` orphans one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NatRule {
    /// 16 hex digits ([`is_marker`]), random per create, in the rule's description.
    pub marker: String,
    /// The intent it was made for.
    pub key: String,
    /// The controller generation that last proved it.
    pub generation: String,
    /// The integrated edge, site, network and family of its intent.
    pub edge: String,
    pub site: String,
    pub network: String,
    pub family: Family,
    /// The controller's id of the rule, once known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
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

/// How far an intent got on the controller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NatState {
    /// `manage`: Picket's rule is in place and a read-back shows exactly the wanted rule.
    Verified,
    /// `manage`: the controller accepted a write; its read-back doesn't show it (yet).
    Accepted,
    /// `check`: an enabled rule of the controller redirects the network's port-53 traffic to
    /// the target. A rule Picket doesn't own is never adopted.
    Present,
    /// No rule redirects the network's port-53 traffic to the target.
    Missing,
    /// An administrator's rule also redirects or excludes the network's port-53 traffic
    /// (`conflicts`): Picket writes nothing, and its own rule, if any, stays.
    Conflict,
    /// The key's role is read-only: nothing was written.
    ReadOnly,
    /// Controller writes are off in Picket: nothing was written.
    WritesDisabled,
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

/// The designated edge's answer for one intent; core adds one per rule still to clean up.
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
    /// The controller id of the rule Picket owns under this key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// The marker of that rule (in its description): what a cleanup is dismissed by.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    /// The rule this result is about when it isn't Picket's own: the matching rule in `check`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched: Option<String>,
    /// Administrators' rules on the same traffic, by id.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<String>,
    /// Picket's own rule was changed or removed outside Picket since the last pass, and was put
    /// back.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub drift: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ControllerError>,
    /// Unix seconds of the pass that found this.
    pub at: i64,
}

impl NatResult {
    /// Whether this result shows the controller holding the wanted redirect.
    pub fn in_place(&self) -> bool {
        matches!(self.state, NatState::Verified | NatState::Present)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_defaults_to_off() {
        let p: NetworkPolicy = serde_json::from_str(r#"{"network":"n1"}"#).unwrap();
        assert_eq!(p.redirect, RedirectMode::Off);
        assert_eq!(p.destination, FwMode::Off);
        assert_eq!(p.ipv6, Ipv6Dns::Reject);
        assert!(!p.needs_helper());
        assert!(serde_json::from_str::<NetworkPolicy>(r#"{"network":"n1","nat":true}"#).is_err());
    }

    #[test]
    fn keys_are_stable_and_distinct() {
        let a = nat_key("e1", "s1", "n1", Family::Ipv4);
        assert_eq!(a, nat_key("e1", "s1", "n1", Family::Ipv4));
        assert_eq!(a.len(), 32);
        assert_ne!(a, nat_key("e1", "s1", "n1", Family::Ipv6));
        assert_ne!(a, nat_key("e2", "s1", "n1", Family::Ipv4));
        assert_ne!(
            a,
            nat_key("e1", "s2", "n1", Family::Ipv4),
            "a site change is another key"
        );
        assert!(crate::unifi::is_object_id(&a));
        assert!(is_marker("0123456789abcdef"));
        assert!(!is_marker("0123456789ABCDEF"));
        assert!(!is_marker("0123"));
    }
}
