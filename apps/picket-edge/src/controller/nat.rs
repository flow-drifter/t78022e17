//! The designated edge's port-53 NAT rules (#729 §5): what core's intents
//! (`requests.controller_nat`) ask of the controller, one pass at a time on the worker's one
//! connection, never from the DNS path.
//!
//! Endpoint (UniFi Network 11.1.61): `GET`/`POST {NETWORK}/v2/api/site/<site>/nat`,
//! `PUT`/`DELETE …/nat/<id>`. A `manage` intent gets one network-scoped DNAT rule per family:
//! ingress the network's id, any source, any destination address, TCP and UDP to port 53,
//! translated to the integrated edge's verified listener. The body Picket sends is its best
//! reading of the controller's own rules ([`desired_body`]); nothing is taken as done until a
//! read-back shows a rule with the wanted meaning ([`Rule::is_wanted`]), and a controller that
//! normalises it into anything else is reported `accepted` (with `mismatch`), never `verified`.
//!
//! - **Ownership** is the rule id Picket recorded when it created the rule ([`Owned`], kept in
//!   `state.json`). A rule is never adopted by its name. Before a create goes out, a random
//!   marker is recorded and put in the rule's description: a create the edge stopped during is
//!   found by that marker alone at the next pass (and an unmarked rule is never taken for it).
//! - **Administrators' rules** are never changed. One that also redirects, or excludes, the
//!   network's port-53 traffic is a `conflict`: Picket then writes nothing for that intent.
//! - **Check** reads and reports (`present`, `missing`, `conflict`) and writes nothing; neither
//!   does a key whose role is read-only, or a controller with Picket's writes off.
//! - **Update in place:** a rule Picket owns that differs from what is wanted (a new listener
//!   port, a drift) is put back with `PUT` under the same id, every other field as read.
//! - **Decommission:** a rule Picket owns under a key the manifest no longer lists is deleted
//!   and the deletion read back; until then the key is reported `cleanup_pending`. An intent
//!   without a target (no verified listener yet) leaves an owned rule as it is, so an
//!   integrated edge's outage keeps the redirect and its queries fail closed.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use async_trait::async_trait;
use http::Method;
use serde_json::{Value, json};

use picket_api::unifi::{ControllerError, Role};
use picket_api::unifi_nat::{
    DNS_PORT, Family, NAT_DESCRIPTION_PREFIX, NatIntent, NatResult, NatState, RedirectMode,
};

use super::client::{ControllerClient, MAX_SMALL, code, decode};
use super::read::{MAX_META_BYTES, NETWORK};

/// A rule Picket owns (or is creating) under one intent key, as `state.json` keeps it.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Owned {
    /// The site's `_id`.
    pub site: String,
    pub network: String,
    pub family: Family,
    /// The rule's id, once the controller gave it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Set while a create may be under way: the random tag the new rule's description carries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
}

/// Where the owned rules are kept between passes and restarts. A save must succeed before a
/// create goes out.
#[async_trait]
pub trait Store: Send + Sync {
    async fn save(&self, owned: &BTreeMap<String, Owned>) -> Result<(), String>;
}

/// What a pass may do.
#[derive(Clone, Debug)]
pub struct Context {
    /// Site `_id` → the name its API paths use, from the last complete read.
    pub sites: BTreeMap<String, String>,
    /// Picket's controller writes are on.
    pub writes: bool,
    /// The key's role, from the last complete read.
    pub role: Role,
    /// Unix seconds, for results.
    pub now: i64,
}

impl Context {
    fn write_gate(&self) -> Option<(NatState, ControllerError)> {
        if !self.writes {
            Some((
                NatState::WritesDisabled,
                ControllerError::new(code::WRITES_DISABLED, "writes are off for this controller"),
            ))
        } else if self.role != Role::Admin {
            Some((
                NatState::ReadOnly,
                ControllerError::new(code::READ_ONLY, "the API key's role doesn't permit writes"),
            ))
        } else {
            None
        }
    }
}

pub fn nat_path(site: &str, id: Option<&str>) -> String {
    match id {
        Some(id) => format!("{NETWORK}/v2/api/site/{site}/nat/{id}"),
        None => format!("{NETWORK}/v2/api/site/{site}/nat"),
    }
}

fn family_text(f: Family) -> &'static str {
    match f {
        Family::Ipv4 => "IPV4",
        Family::Ipv6 => "IPV6",
    }
}

/// The body of the rule Picket keeps for `intent` at `target`.
pub fn desired_body(intent: &NatIntent, target: SocketAddr, marker: &str) -> Value {
    json!({
        "type": "DNAT",
        "description": format!("{NAT_DESCRIPTION_PREFIX} [{marker}]"),
        "enabled": true,
        "exclude": false,
        "logging": false,
        "in_interface": intent.network,
        "ip_version": family_text(intent.family),
        "protocol": "tcp_udp",
        "ip_address": target.ip().to_canonical().to_string(),
        "port": target.port().to_string(),
        "source_filter": {
            "filter_type": "NONE", "address": "", "port": "", "firewall_group_ids": [],
            "invert_address": false, "invert_port": false,
        },
        "destination_filter": {
            "filter_type": "ADDRESS_AND_PORT", "address": "", "port": DNS_PORT.to_string(),
            "firewall_group_ids": [], "invert_address": false, "invert_port": false,
        },
        "setting_preference": "manual",
        "pppoe_use_base_interface": false,
    })
}

/// One NAT rule as read, by what it means for port-53 traffic.
#[derive(Clone, Debug)]
pub struct Rule {
    pub id: String,
    raw: Value,
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn flag(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// Whether a port filter (`"53"`, `"53,853"`, `"1-1024"`; empty: any) holds port 53.
fn holds_53(p: &str) -> bool {
    let p = p.trim();
    p.is_empty()
        || p.split(',').any(|part| match part.split_once('-') {
            Some((a, b)) => {
                a.trim().parse::<u16>().is_ok_and(|a| a <= DNS_PORT)
                    && b.trim().parse::<u16>().is_ok_and(|b| b >= DNS_PORT)
            }
            None => part.trim().parse::<u16>() == Ok(DNS_PORT),
        })
}

/// The translated port, as a number or text.
fn port_of(v: &Value) -> Option<u16> {
    match v.get("port")? {
        Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
        Value::String(t) => t.trim().parse().ok(),
        _ => None,
    }
}

impl Rule {
    fn of(raw: Value) -> Option<Self> {
        let id = s(&raw, "_id").or_else(|| s(&raw, "id"))?.to_string();
        picket_api::unifi::is_object_id(&id).then_some(Self { id, raw })
    }

    fn enabled(&self) -> bool {
        self.raw.get("enabled").and_then(Value::as_bool).unwrap_or(true)
    }

    fn description(&self) -> &str {
        s(&self.raw, "description").unwrap_or("")
    }

    fn is_dnat(&self) -> bool {
        s(&self.raw, "type").is_some_and(|t| t.eq_ignore_ascii_case("DNAT"))
    }

    /// Whether the rule can act on port-53 traffic arriving from `network` in `family`: its
    /// ingress, family, protocol and destination port don't rule that out.
    fn touches(&self, network: &str, family: Family) -> bool {
        if !self.enabled() || flag(&self.raw, "is_predefined") {
            return false;
        }
        let t = s(&self.raw, "type").unwrap_or("");
        if t.eq_ignore_ascii_case("SNAT") || t.eq_ignore_ascii_case("MASQUERADE") {
            return false;
        }
        let ingress = s(&self.raw, "in_interface").unwrap_or("");
        let ingress_ok = ingress.is_empty() || ingress == network || ingress.eq_ignore_ascii_case("all");
        let fam = s(&self.raw, "ip_version").unwrap_or("");
        let fam_ok = fam.is_empty()
            || fam.eq_ignore_ascii_case(family_text(family))
            || fam.eq_ignore_ascii_case("BOTH");
        let proto = s(&self.raw, "protocol").unwrap_or("all").to_ascii_lowercase();
        let proto_ok = proto.contains("tcp") || proto.contains("udp") || proto == "all";
        let dst = self.raw.get("destination_filter").cloned().unwrap_or(Value::Null);
        let port_ok = flag(&dst, "invert_port") || holds_53(s(&dst, "port").unwrap_or(""));
        ingress_ok && fam_ok && proto_ok && port_ok
    }

    /// Whether the rule is exactly the redirect `intent` wants to `target`.
    pub fn is_wanted(&self, intent: &NatIntent, target: SocketAddr) -> bool {
        let r = &self.raw;
        let src = r.get("source_filter").cloned().unwrap_or(Value::Null);
        let dst = r.get("destination_filter").cloned().unwrap_or(Value::Null);
        let empty = |v: &Value, k: &str| s(v, k).is_none_or(|x| x.trim().is_empty());
        let no_groups = |v: &Value| {
            v.get("firewall_group_ids")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
        };
        let src_any = (s(&src, "filter_type").is_none_or(|t| t.eq_ignore_ascii_case("NONE"))
            || (empty(&src, "address") && empty(&src, "port")))
            && no_groups(&src)
            && !flag(&src, "invert_address")
            && !flag(&src, "invert_port");
        let dst_53 = s(&dst, "filter_type").is_none_or(|t| !t.eq_ignore_ascii_case("NONE"))
            && s(&dst, "port").is_some_and(|p| p.trim() == DNS_PORT.to_string())
            && empty(&dst, "address")
            && no_groups(&dst)
            && !flag(&dst, "invert_address")
            && !flag(&dst, "invert_port");
        let target_ok = s(r, "ip_address")
            .and_then(|a| a.trim().parse::<std::net::IpAddr>().ok())
            .is_some_and(|a| a.to_canonical() == target.ip().to_canonical())
            && port_of(r) == Some(target.port());
        self.is_dnat()
            && self.enabled()
            && !flag(r, "exclude")
            && s(r, "in_interface") == Some(intent.network.as_str())
            && s(r, "ip_version").is_some_and(|f| f.eq_ignore_ascii_case(family_text(intent.family)))
            && s(r, "protocol").is_some_and(|p| p.eq_ignore_ascii_case("tcp_udp"))
            && src_any
            && dst_53
            && target_ok
    }

    /// The rule as read with the wanted fields in place: what a `PUT` sends back.
    fn updated(&self, intent: &NatIntent, target: SocketAddr) -> Value {
        let want = desired_body(intent, target, "");
        let mut out = self.raw.clone();
        if let (Some(o), Some(w)) = (out.as_object_mut(), want.as_object()) {
            for (k, v) in w {
                // Picket's own description (and marker) stays as the rule has it.
                if k != "description" {
                    o.insert(k.clone(), v.clone());
                }
            }
        }
        out
    }
}

/// Reads a site's NAT rules. `None`: the controller has no NAT endpoint (404).
async fn list(client: &ControllerClient, site: &str) -> Result<Option<Vec<Rule>>, ControllerError> {
    let p = nat_path(site, None);
    let r = client.call(Method::GET, &p, None, MAX_META_BYTES).await?;
    if r.status == http::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let v: Value = decode(&p, &r)?;
    // A bare array, or an object wrapping one in `data`.
    let arr = match v {
        Value::Array(a) => a,
        Value::Object(mut o) => match o.remove("data") {
            Some(Value::Array(a)) => a,
            _ => {
                return Err(ControllerError::new(
                    code::INCOMPATIBLE,
                    "the NAT list isn't a list",
                ));
            }
        },
        _ => {
            return Err(ControllerError::new(
                code::INCOMPATIBLE,
                "the NAT list isn't a list",
            ));
        }
    };
    Ok(Some(arr.into_iter().filter_map(Rule::of).collect()))
}

/// Sends one write; any 2xx is acceptance.
async fn send(
    client: &ControllerClient,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ControllerError> {
    let r = client.call(method, path, body, MAX_SMALL).await?;
    if r.status.is_success() && r.body.is_empty() {
        return Ok(Value::Null);
    }
    decode(path, &r)
}

fn new_marker() -> String {
    format!("{:016x}", rand::random::<u64>())
}

/// The id of the rule a create carrying `marker` made, if one is listed.
fn by_marker<'a>(rules: &'a [Rule], marker: &str) -> Option<&'a Rule> {
    let tag = format!("[{marker}]");
    rules.iter().find(|r| r.description().contains(&tag))
}

/// The outcome of one pass: a result per intent and per owned rule left to clean up, and the
/// owned rules after it.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub results: BTreeMap<String, NatResult>,
    pub owned: BTreeMap<String, Owned>,
    /// Something failed and should be retried soon.
    pub retry: bool,
}

/// One pass over `intents` and the rules Picket owns. `decommission`: keys the manifest no
/// longer lists may be cleaned up (false until a manifest was seen this run).
pub async fn reconcile(
    client: &ControllerClient,
    ctx: &Context,
    intents: &[NatIntent],
    owned: BTreeMap<String, Owned>,
    decommission: bool,
    store: &dyn Store,
) -> Outcome {
    let mut out = Outcome {
        owned,
        ..Default::default()
    };
    let result = |state, error: Option<ControllerError>| NatResult {
        state,
        error,
        at: ctx.now,
        ..Default::default()
    };
    let wanted: BTreeSet<&str> = intents.iter().map(|i| i.key.as_str()).collect();
    let mut sites: BTreeSet<String> = intents.iter().map(|i| i.site.clone()).collect();
    if decommission {
        sites.extend(
            out.owned
                .iter()
                .filter(|(k, _)| !wanted.contains(k.as_str()))
                .map(|(_, o)| o.site.clone()),
        );
    }
    for site in sites {
        let site_intents: Vec<&NatIntent> = intents.iter().filter(|i| i.site == site).collect();
        let fail_all = |out: &mut Outcome, state: NatState, e: ControllerError| {
            for i in &site_intents {
                let mut r = result(state, Some(e.clone()));
                r.rule_id = out.owned.get(&i.key).and_then(|o| o.rule_id.clone());
                out.results.insert(i.key.clone(), r);
            }
            for (k, o) in out
                .owned
                .iter()
                .filter(|(k, o)| o.site == site && !wanted.contains(k.as_str()))
            {
                let mut r = result(NatState::CleanupPending, Some(e.clone()));
                r.rule_id.clone_from(&o.rule_id);
                out.results.insert(k.clone(), r);
            }
        };
        let Some(name) = ctx.sites.get(&site).cloned() else {
            fail_all(
                &mut out,
                NatState::Failed,
                ControllerError::new(code::NOT_FOUND, "the site isn't one this edge reads"),
            );
            out.retry = true;
            continue;
        };
        let mut rules = match list(client, &name).await {
            Ok(Some(r)) => r,
            Ok(None) => {
                fail_all(
                    &mut out,
                    NatState::Unsupported,
                    ControllerError::new(code::NOT_FOUND, "this controller has no NAT rule endpoint"),
                );
                continue;
            }
            Err(e) => {
                fail_all(&mut out, NatState::Failed, e);
                out.retry = true;
                continue;
            }
        };
        let owned_before = out.owned.clone();
        // Creates the edge stopped during: the marker alone identifies the rule.
        let mut changed = false;
        for o in out.owned.values_mut().filter(|o| o.site == site) {
            if o.rule_id.is_none()
                && let Some(m) = o.marker.clone()
            {
                if let Some(r) = by_marker(&rules, &m) {
                    o.rule_id = Some(r.id.clone());
                }
                o.marker = None;
                changed = true;
            }
        }
        out.owned.retain(|_, o| o.rule_id.is_some() || o.marker.is_some());
        if changed && let Err(e) = store.save(&out.owned).await {
            tracing::warn!("saving the owned NAT rules: {e}");
        }
        for intent in &site_intents {
            let r = one(client, ctx, &name, intent, &mut rules, &mut out, store).await;
            out.retry |= r.state == NatState::Failed || r.state == NatState::Accepted;
            out.results.insert(intent.key.clone(), r);
        }

        if !decommission {
            continue;
        }
        let gone: Vec<(String, Owned)> = out
            .owned
            .iter()
            .filter(|(k, o)| o.site == site && !wanted.contains(k.as_str()))
            .map(|(k, o)| (k.clone(), o.clone()))
            .collect();
        for (k, o) in gone {
            let Some(id) = o.rule_id.clone() else {
                out.owned.remove(&k);
                continue;
            };
            if !rules.iter().any(|r| r.id == id) {
                // Already gone (removed by hand, or a deletion whose answer was lost).
                out.owned.remove(&k);
                continue;
            }
            if let Some((_, e)) = ctx.write_gate() {
                let mut r = result(NatState::CleanupPending, Some(e));
                r.rule_id = Some(id);
                out.results.insert(k, r);
                continue;
            }
            let del = send(client, Method::DELETE, &nat_path(&name, Some(&id)), None).await;
            let gone_now = match del {
                Ok(_) => true,
                Err(e) if e.code == code::NOT_FOUND => true,
                Err(e) => {
                    let mut r = result(NatState::CleanupPending, Some(e));
                    r.rule_id = Some(id);
                    out.results.insert(k, r);
                    out.retry = true;
                    continue;
                }
            };
            // Read back: the deletion counts only once the rule is no longer listed.
            match list(client, &name).await {
                Ok(Some(after)) if gone_now && !after.iter().any(|r| r.id == id) => {
                    rules = after;
                    out.owned.remove(&k);
                }
                Ok(_) => {
                    let mut r = result(
                        NatState::CleanupPending,
                        Some(ControllerError::new(
                            code::MISMATCH,
                            "the rule is still listed after its deletion",
                        )),
                    );
                    r.rule_id = Some(id);
                    out.results.insert(k, r);
                    out.retry = true;
                }
                Err(e) => {
                    let mut r = result(NatState::CleanupPending, Some(e));
                    r.rule_id = Some(id);
                    out.results.insert(k, r);
                    out.retry = true;
                }
            }
        }
        if out.owned != owned_before
            && let Err(e) = store.save(&out.owned).await
        {
            tracing::warn!("saving the owned NAT rules: {e}");
        }
    }
    out
}

/// One intent against its site's rules (`name`: the site's path name). `rules` is refreshed by
/// a write's read-back.
async fn one(
    client: &ControllerClient,
    ctx: &Context,
    name: &str,
    intent: &NatIntent,
    rules: &mut Vec<Rule>,
    out: &mut Outcome,
    store: &dyn Store,
) -> NatResult {
    let ours: BTreeSet<String> = out.owned.values().filter_map(|o| o.rule_id.clone()).collect();
    let mut res = NatResult {
        at: ctx.now,
        ..Default::default()
    };
    let owned_id = out.owned.get(&intent.key).and_then(|o| o.rule_id.clone());
    res.rule_id.clone_from(&owned_id);
    let own = owned_id
        .as_deref()
        .and_then(|id| rules.iter().find(|r| r.id == id))
        .cloned();
    // Administrators' rules on the same traffic (Picket's own rules for other keys never are).
    let others: Vec<&Rule> = rules
        .iter()
        .filter(|r| !ours.contains(&r.id) && r.touches(&intent.network, intent.family))
        .collect();
    let matched = intent.target.and_then(|t| {
        others
            .iter()
            .find(|r| r.is_wanted(intent, t))
            .map(|r| r.id.clone())
    });

    if intent.mode != RedirectMode::Manage {
        // Check: read only. A rule Picket owns is reported, never changed or adopted further.
        res.conflicts = others
            .iter()
            .filter(|r| Some(&r.id) != matched.as_ref())
            .map(|r| r.id.clone())
            .collect();
        let own_ok = matches!((&own, intent.target), (Some(r), Some(t)) if r.is_wanted(intent, t));
        res.matched.clone_from(&matched);
        res.state = if !res.conflicts.is_empty() {
            NatState::Conflict
        } else if own_ok {
            NatState::Verified
        } else if matched.is_some() {
            NatState::Present
        } else if intent.target.is_none() {
            NatState::NoTarget
        } else {
            NatState::Missing
        };
        return res;
    }

    res.conflicts = others.iter().map(|r| r.id.clone()).collect();
    if !res.conflicts.is_empty() {
        res.state = NatState::Conflict;
        return res;
    }
    let Some(target) = intent.target else {
        res.state = NatState::NoTarget;
        return res;
    };
    if let Some(r) = &own
        && r.is_wanted(intent, target)
    {
        res.state = NatState::Verified;
        return res;
    }
    // A write is needed: Picket's own rule changed or gone, a new target, or no rule yet.
    res.drift = owned_id.is_some();
    if let Some((state, e)) = ctx.write_gate() {
        res.state = state;
        res.error = Some(e);
        return res;
    }
    let written = match &own {
        Some(r) => {
            let id = r.id.clone();
            send(
                client,
                Method::PUT,
                &nat_path(name, Some(&id)),
                Some(&r.updated(intent, target)),
            )
            .await
            .map(|_| id)
        }
        None => {
            // The marker goes to disk first: a create cut short is found by it, never by name.
            let marker = new_marker();
            out.owned.insert(
                intent.key.clone(),
                Owned {
                    site: intent.site.clone(),
                    network: intent.network.clone(),
                    family: intent.family,
                    rule_id: None,
                    marker: Some(marker.clone()),
                },
            );
            if let Err(e) = store.save(&out.owned).await {
                out.owned.remove(&intent.key);
                res.state = NatState::Failed;
                res.error = Some(ControllerError::new("state", crate::diag::truncate(&e, 128)));
                return res;
            }
            send(
                client,
                Method::POST,
                &nat_path(name, None),
                Some(&desired_body(intent, target, &marker)),
            )
            .await
            .map(|v| {
                let v = match v {
                    Value::Array(mut a) if !a.is_empty() => a.swap_remove(0),
                    v => v.get("data").and_then(|d| d.get(0)).cloned().unwrap_or(v),
                };
                s(&v, "_id").or_else(|| s(&v, "id")).unwrap_or("").to_string()
            })
        }
    };
    let id = match written {
        Ok(id) => id,
        Err(e) => {
            // A create whose answer was lost keeps its marker: the next pass finds the rule by
            // it, or creates anew.
            res.state = NatState::Failed;
            res.error = Some(e);
            return res;
        }
    };
    // Read back: only a listed rule with the wanted meaning counts.
    let after = match list(client, name).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            res.state = NatState::Accepted;
            res.error = Some(ControllerError::new(
                code::NOT_FOUND,
                "the NAT list is gone after the write",
            ));
            return res;
        }
        Err(e) => {
            res.state = NatState::Accepted;
            res.error = Some(e);
            return res;
        }
    };
    let marker = out.owned.get(&intent.key).and_then(|o| o.marker.clone());
    let made = after
        .iter()
        .find(|r| !id.is_empty() && r.id == id)
        .or_else(|| marker.as_deref().and_then(|m| by_marker(&after, m)))
        .cloned();
    if let Some(m) = &made {
        let o = out.owned.entry(intent.key.clone()).or_insert_with(|| Owned {
            site: intent.site.clone(),
            network: intent.network.clone(),
            family: intent.family,
            ..Default::default()
        });
        o.rule_id = Some(m.id.clone());
        o.marker = None;
        if let Err(e) = store.save(&out.owned).await {
            tracing::warn!("saving the owned NAT rules: {e}");
        }
        res.rule_id = Some(m.id.clone());
    }
    *rules = after;
    match made {
        Some(m) if m.is_wanted(intent, target) => res.state = NatState::Verified,
        _ => {
            res.state = NatState::Accepted;
            res.error = Some(ControllerError::new(
                code::MISMATCH,
                "the read-back doesn't show the wanted rule",
            ));
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(target: Option<&str>) -> NatIntent {
        NatIntent {
            key: "k".into(),
            site: "s".into(),
            network: "aaaaaaaaaaaaaaaaaaaaaaaa".into(),
            family: Family::Ipv4,
            mode: RedirectMode::Manage,
            target: target.map(|t| t.parse().unwrap()),
        }
    }

    fn rule(v: Value) -> Rule {
        Rule::of(v).unwrap()
    }

    #[test]
    fn the_body_it_sends_is_what_it_wants() {
        let i = intent(Some("192.168.10.1:53"));
        let t = i.target.unwrap();
        let mut b = desired_body(&i, t, "m1");
        b["_id"] = json!("bbbbbbbbbbbbbbbbbbbbbbbb");
        let r = rule(b.clone());
        assert!(r.is_wanted(&i, t));
        assert!(!r.is_wanted(&i, "192.168.10.1:5353".parse().unwrap()));
        assert!(r.touches(&i.network, Family::Ipv4));
        assert!(!r.touches(&i.network, Family::Ipv6));
        assert!(!r.touches("other", Family::Ipv4));
        // The port as a number reads the same.
        b["port"] = json!(53);
        assert!(rule(b.clone()).is_wanted(&i, t));
        // Any narrowing or widening breaks it.
        for (k, v) in [
            ("protocol", json!("udp")),
            ("enabled", json!(false)),
            ("exclude", json!(true)),
            ("in_interface", json!("")),
            ("ip_address", json!("192.168.10.2")),
        ] {
            let mut x = b.clone();
            x[k] = v;
            assert!(!rule(x).is_wanted(&i, t), "{k}");
        }
        let mut x = b.clone();
        x["source_filter"]["address"] = json!("192.168.10.0/25");
        x["source_filter"]["filter_type"] = json!("ADDRESS_AND_PORT");
        assert!(!rule(x).is_wanted(&i, t));
        let mut x = b.clone();
        x["destination_filter"]["filter_type"] = json!("NONE");
        assert!(!rule(x).is_wanted(&i, t));
    }

    #[test]
    fn port_filters_and_ingress_decide_what_a_rule_touches() {
        assert!(holds_53(""));
        assert!(holds_53("53"));
        assert!(holds_53("853,53"));
        assert!(holds_53("1-1024"));
        assert!(!holds_53("853"));
        assert!(!holds_53("54-100"));
        let r = |mut v: Value| {
            v["_id"] = json!("cccccccccccccccccccccccc");
            rule(v)
        };
        // No ingress, family, protocol or port: everything, port 53 included.
        assert!(r(json!({"type": "DNAT"})).touches("n", Family::Ipv6));
        assert!(!r(json!({"type": "DNAT", "enabled": false})).touches("n", Family::Ipv4));
        assert!(!r(json!({"type": "MASQUERADE"})).touches("n", Family::Ipv4));
        assert!(
            !r(json!({"type": "DNAT", "destination_filter": {"port": "443"}})).touches("n", Family::Ipv4)
        );
        assert!(
            r(json!({"type": "DNAT", "destination_filter": {"port": "443", "invert_port": true}}))
                .touches("n", Family::Ipv4)
        );
        assert!(!r(json!({"type": "DNAT", "in_interface": "m"})).touches("n", Family::Ipv4));
        assert!(!r(json!({"type": "DNAT", "is_predefined": true})).touches("n", Family::Ipv4));
    }

    #[test]
    fn an_update_keeps_every_other_field_and_the_description() {
        let i = intent(Some("192.168.10.1:5353"));
        let r = rule(json!({
            "_id": "dddddddddddddddddddddddd", "description": "Picket DNS redirect [m1]",
            "rule_index": 7, "future_field": {"x": 1}, "port": "53", "type": "DNAT",
        }));
        let u = r.updated(&i, i.target.unwrap());
        assert_eq!(u["rule_index"], 7);
        assert_eq!(u["future_field"]["x"], 1);
        assert_eq!(u["description"], "Picket DNS redirect [m1]");
        assert_eq!(u["port"], "5353");
        assert_eq!(u["_id"], "dddddddddddddddddddddddd");
    }
}
