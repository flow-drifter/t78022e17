//! `picket-edge explain <name> [--type A] [--client IP[%IFACE]] [--interface IFACE] [--profile DNS_NAME]`:
//! the full ladder trace for a name with the bundle versions and the deciding rule, from the
//! active state, offline (no upstream or provider is called).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use serde_json::{Value, json};

use picket_api::edge_config::{BlockResponseType, FailMode};
use picket_api::logs::Refusal;
use picket_rules::matcher::{Outcome, host_mapping_rewrites};
use picket_wire::QName;
use picket_wire::types::rtype;

use super::cold::ColdBudget;
use super::filter::{self, Scope, Who};
use super::profiles::Choice;
use super::reached::{Reached, reached};
use super::runtime::NameRoute;
use crate::admin::AdminError;
use crate::edge::Edge;

fn outcome_text(o: &Outcome) -> Value {
    match o {
        Outcome::None => json!("none"),
        Outcome::Exception => json!("exception"),
        Outcome::Block => json!("block"),
        Outcome::Allow => json!("allow"),
        Outcome::InScope => json!("in_scope"),
        Outcome::Rewrite(a) => json!({"rewrite": format!("{a:?}")}),
        Outcome::HostMapping(ips) => json!({"host_mapping": ips}),
    }
}

fn refusal_why(refusal: Option<Refusal>, choice: &Choice) -> String {
    let reason = match refusal {
        Some(Refusal::NetworkUnassigned) => "the client's network has no DNS profile",
        Some(Refusal::DefaultNone) => "ordinary DNS is disabled (default is None)",
        Some(Refusal::GroupConflict) => "the client is in multiple Picket default groups",
        Some(Refusal::TagConflict) => "the UniFi device has multiple Picket default tags",
        Some(Refusal::DeviceUntagged) => "the adopted UniFi device has no Picket default tag",
        Some(Refusal::PendingAdoption) => "the UniFi device is pending adoption",
        Some(Refusal::AdoptionUnknown) => "the controller didn't report the UniFi device's adoption state",
        Some(Refusal::UnknownNetwork) => "the client's network isn't in the UniFi assignment",
        Some(Refusal::UnresolvedIdentity) => "the client's local identity isn't resolved yet",
        Some(Refusal::AssignmentExpired) => "the UniFi assignment lease expired",
        Some(Refusal::AssignmentMissing) => "no verifiable UniFi assignment is active",
        Some(Refusal::NamedNotPermitted) => "the named profile isn't one the client may use",
        Some(Refusal::GatewayUnverified) => {
            "the query couldn't be verified as originating from the gateway itself"
        }
        Some(Refusal::SharedResolver) => {
            "the query came from a shared local resolver rather than directly from a client"
        }
        None => match choice {
            Choice::NamedRefused => "the named profile isn't one the client may use",
            Choice::Refused | Choice::Profile(_) => "the UniFi assignment gives the client no profile",
        },
    };
    let wire = match choice {
        Choice::NamedRefused => "DoH 403, DoT REFUSED, EDE 18",
        Choice::Refused | Choice::Profile(_) => "REFUSED, EDE 18",
    };
    format!("{reason} ({wire})")
}

fn reason_json(b: &picket_bundle::Bundle, r: &picket_bundle::Reason, labels: &[&[u8]]) -> Value {
    json!({
        "kind": r.kind,
        "key": r.key_text(b, labels),
        "cold": r.cold,
        "part": r.part.key(),
        "head": picket_api::ids::short_id(&r.head),
        "level": r.level.map(|l| format!("{l:?}")),
    })
}

/// Parses a client address (`IP` or `IPv6%ZONE`) for `explain`.
pub(crate) fn parse_client(raw: &str) -> Result<(IpAddr, Option<&str>), String> {
    if let Some((addr, zone)) = raw.split_once('%') {
        if zone.is_empty() {
            return Err(format!("missing interface zone after '%' in {raw:?}"));
        }
        let v6: Ipv6Addr = addr.parse().map_err(|_| {
            if addr.parse::<Ipv4Addr>().is_ok() {
                format!("zone identifier is only valid for IPv6 addresses: {raw:?}")
            } else {
                format!("bad client address {raw:?}")
            }
        })?;
        return Ok((IpAddr::V6(v6), Some(zone)));
    }
    let ip: IpAddr = raw.parse().map_err(|_| format!("bad client address {raw:?}"))?;
    Ok((ip, None))
}

fn parse_client_arg(raw: Option<&str>) -> Result<(IpAddr, Option<&str>), AdminError> {
    match raw {
        None => Ok((IpAddr::V4(Ipv4Addr::LOCALHOST), None)),
        Some(c) => parse_client(c).map_err(AdminError::bad_args),
    }
}

fn resolve_interface_ref(spec: &str, table: &super::interfaces::Table) -> Result<u32, AdminError> {
    if spec.is_empty() {
        return Err(AdminError::bad_args("interface must not be empty"));
    }
    if let Some((&idx, _)) = table.names.iter().find(|(_, name)| name.as_ref() == spec) {
        return Ok(idx);
    }
    if let Ok(idx) = spec.parse::<u32>() {
        if idx == 0 {
            return Err(AdminError::bad_args("interface index must be non-zero"));
        }
        if table.names.contains_key(&idx) {
            return Ok(idx);
        }
    }
    Err(AdminError::bad_args(format!("unknown interface {spec:?}")))
}

fn parse_ingress_arg(
    args: &Value,
    zone: Option<&str>,
    table: &super::interfaces::Table,
) -> Result<Option<u32>, AdminError> {
    let from_zone = match zone {
        Some(z) => Some(resolve_interface_ref(z, table)?),
        None => None,
    };
    let from_iface = match args.get("interface") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(resolve_interface_ref(s, table)?),
        Some(_) => return Err(AdminError::bad_args("interface must be a string")),
    };
    if let (Some(z), Some(i)) = (from_zone, from_iface)
        && z != i
    {
        return Err(AdminError::bad_args(
            "client zone and interface refer to different interfaces",
        ));
    }
    Ok(from_zone.or(from_iface))
}

/// The `explain` admin command.
pub async fn explain(edge: Arc<Edge>, args: Value) -> Result<Value, AdminError> {
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 1024)
        .ok_or_else(|| AdminError::bad_args("explain needs a name"))?;
    let qn = QName::from_text(name).map_err(|e| AdminError::bad_args(format!("bad name: {e}")))?;
    let qtype = match args.get("type").and_then(Value::as_str) {
        None => rtype::A,
        Some(t) => picket_wire::types::rtype_from_text(&t.to_ascii_uppercase())
            .or_else(|| t.parse().ok())
            .ok_or_else(|| AdminError::bad_args(format!("unknown type {t:?}")))?,
    };
    let (client, client_zone) = match args.get("client") {
        None | Some(Value::Null) => parse_client_arg(None)?,
        Some(Value::String(c)) => parse_client_arg(Some(c))?,
        Some(_) => return Err(AdminError::bad_args("client must be a string")),
    };
    let named = args.get("profile").and_then(Value::as_str);
    let active = edge.active();
    let Some(rt) = active.dns.clone() else {
        return Err(AdminError::new("not_ready", "no config is active yet"));
    };
    let snap = edge.dns.interfaces.snapshot();
    let ingress = parse_ingress_arg(&args, client_zone, snap.last_table())?;
    let src = client.to_canonical();
    let r = super::assigned::resolve_arrived_in(
        &edge,
        &active,
        &rt,
        active.config_version.as_deref(),
        src,
        ingress,
        named,
        None,
    );
    let (device, dkey) = (&r.device, &r.key);
    let mut out = json!({
        "name": qn.as_name().log_text(),
        "type": picket_wire::types::TypeText(qtype).to_string(),
        "source_addr": src,
        "device": {"key": dkey.text(), "name": device.log_name()},
        "versions": active.versions.as_deref(),
        "assignment": r.assignment(),
        "network": r.network(),
        "selected": r.selected.map(|s| s.as_str()),
        "refusal": r.refusal.map(|s| s.as_str()),
    });
    if let Some(link) = ingress {
        out["ingress"] = json!(link);
        if let Some(iface) = snap.last_table().names.get(&link) {
            out["interface"] = json!(&**iface);
        }
    }
    // What a connection to the name, seen by a sensor, counts as. The `profile` argument doesn't
    // apply: nobody can see which profile a connection's client asked under.
    out["connection"] = match reached(&edge, src, ingress, None, &qn).await {
        Reached::NotBlocked(_) => json!({"result": "not_blocked"}),
        Reached::Blocked { profile, hit, .. } => json!({
            "result": "blocked",
            "profile": &*profile,
            "bundle": &*hit.bundle,
            "head": hit.short_head(),
            "key": hit.key(),
        }),
        Reached::Uncertain(why) => json!({"result": "uncertain", "why": why.as_str()}),
    };
    let pid = match r.choice.clone() {
        Choice::Profile(p) => p,
        Choice::Refused | Choice::NamedRefused => {
            out["decision"] = json!("refused");
            out["why"] = json!(refusal_why(r.refusal, &r.choice));
            return Ok(out);
        }
    };
    let Some(profile) = rt.profile(&pid).cloned() else {
        return Err(AdminError::internal("chosen profile missing"));
    };
    out["profile"] = json!(&*profile.id);
    let n = qn.as_name();
    let edge_ips;
    let local = match rt.route(&profile, n, picket_wire::types::class::IN) {
        NameRoute::Edge => {
            edge_ips = r.edge_ips(&edge, None);
            Some((
                Some(&edge_ips[..]),
                "the edge's own name, answered with its address on the client's network",
            ))
        }
        NameRoute::Core(ips) => Some((Some(ips), "core's own name, answered with core's addresses")),
        NameRoute::Local(Some(none @ [])) => Some((
            Some(none),
            "asks for the resolver's own encrypted DNS, answered locally: none is offered",
        )),
        NameRoute::Local(Some(ips)) => Some((Some(ips), "localhost loopback")),
        NameRoute::Local(None) => Some((None, "the edge answers this name locally with NXDOMAIN")),
        NameRoute::Zone(z, fallback) => {
            out["decision"] = json!("forward");
            out["forward_zone"] = json!({"zone": &*z.id, "group": &*z.group, "fallback": if fallback { "default" } else { "none" }});
            return Ok(out);
        }
        NameRoute::Default => None,
    };
    if let Some((ips, why)) = local {
        out["decision"] = json!("local");
        out["why"] = json!(why);
        out["rcode"] = json!(if ips.is_some() { "NOERROR" } else { "NXDOMAIN" });
        out["answers"] = json!(
            ips.unwrap_or_default()
                .iter()
                .filter(|a| (qtype == rtype::A && a.is_ipv4()) || (qtype == rtype::AAAA && a.is_ipv6()))
                .collect::<Vec<_>>()
        );
        return Ok(out);
    }
    let mac = device.mac.as_ref().map(super::assigned::MacText::new);
    let names: Vec<&str> = mac.iter().map(super::assigned::MacText::as_str).collect();
    let tags: [&str; 1] = [&profile.ctag];
    let who = Who {
        ip: src,
        names: &names,
        tags: &tags,
    };
    let labels: Vec<&[u8]> = qn.labels().collect();
    let ctx = picket_rules::QueryCtx {
        qtype,
        client_ip: Some(src),
        client_names: &names,
        client_tags: &tags,
    };
    let mut steps = vec![];
    let mut decided: Option<Value> = None;
    let mut blocked = false;
    if let Some(h) = edge.dns.temp_allows(&edge).find(dkey, &profile.id, n) {
        let s = json!({"step": 1, "temporary_allow": h.allow_id});
        decided.get_or_insert_with(|| s.clone());
        steps.push(s);
    }
    for id in &profile.cfg.allow {
        let Some(b) = active.bundles.get(id) else {
            steps.push(json!({"step": 2, "bundle": id, "loaded": false}));
            continue;
        };
        let d = b.lookup_labels(&labels, &ctx);
        let s = json!({
            "step": 2, "bundle": id, "head": picket_api::ids::short_id(b.head()),
            "outcome": outcome_text(&d.outcome),
            "reason": d.reason.as_ref().map(|r| reason_json(b, r, &labels)),
        });
        if d.outcome == Outcome::Allow {
            decided.get_or_insert_with(|| s.clone());
        }
        steps.push(s);
        // Union mode (#153 §3.5 tier 1), as the pipeline asks it: while an allow bundle's parts
        // swap, what the version it ran before allowed is still allowed.
        if d.outcome != Outcome::Allow
            && let Some(p) = b.previous()
        {
            let d = p.lookup_labels(&labels, &ctx);
            let s = json!({
                "step": 2, "bundle": id, "head": picket_api::ids::short_id(p.head()),
                "retained": true,
                "outcome": outcome_text(&d.outcome),
                "reason": d.reason.as_ref().map(|r| reason_json(p, r, &labels)),
            });
            if d.outcome == Outcome::Allow {
                decided.get_or_insert_with(|| s.clone());
            }
            steps.push(s);
        }
    }
    // The block bundles, and the include bundles of lookups with `fail_mode: closed`, that can't be
    // asked: DNS refuses the name when nothing decides it.
    let mut unchecked: Vec<String> = vec![];
    for id in &profile.cfg.block {
        let Some(b) = active.bundles.get(id) else {
            if active.bundles.missing.iter().any(|(m, _)| **m == **id) {
                unchecked.push(id.clone());
            }
            steps.push(json!({"step": 3, "bundle": id, "loaded": false}));
            continue;
        };
        let mut d = b.lookup_labels(&labels, &ctx);
        let mut cold = json!(null);
        if d.cold == picket_bundle::ColdCheck::Needed {
            match active.bundles.pages.clone() {
                Some(r) => {
                    let b2 = Arc::clone(b);
                    let q2 = qn.clone();
                    if let Ok(c) = tokio::task::spawn_blocking(move || b2.lookup_cold(&q2, &*r)).await {
                        d = d.with_cold(c);
                    }
                }
                None => cold = json!("unchecked (cold part not readable)"),
            }
        }
        if !cold.is_null() || matches!(d.cold, picket_bundle::ColdCheck::Unchecked { .. }) {
            unchecked.push(id.clone());
        }
        let s = json!({
            "step": 3, "bundle": id, "head": picket_api::ids::short_id(b.head()),
            "outcome": outcome_text(&d.outcome),
            "reason": d.reason.as_ref().map(|r| reason_json(b, r, &labels)),
            "cold": if cold.is_null() { json!(format!("{:?}", d.cold)) } else { cold },
        });
        if decided.is_none()
            && matches!(
                d.outcome,
                Outcome::Block | Outcome::Rewrite(_) | Outcome::HostMapping(_)
            )
        {
            blocked = match &d.outcome {
                Outcome::Block => true,
                // Any other answer than the mapping's addresses is a block, as in the pipeline.
                Outcome::HostMapping(ips) => {
                    let null_ip = profile.cfg.block_response.kind == BlockResponseType::NullIp;
                    !host_mapping_rewrites(qtype, ips, null_ip)
                }
                _ => false,
            };
            decided = Some(s.clone());
        }
        steps.push(s);
    }
    out["ladder"] = json!(steps);
    // Step 4: which sync lookups the name is in scope for (no call is made).
    let mut looks = vec![];
    let allowed = decided.as_ref().is_some_and(|d| d["step"] == 1 || d["step"] == 2);
    for att in &profile.sync {
        let Some(c) = active.services.lookup(&att.provider) else {
            looks.push(json!({"provider": &*att.provider, "configured": false}));
            continue;
        };
        let s = c.settings();
        let scope = filter::scope(
            &active.bundles,
            [&s.scope.include_bundles, &att.include],
            [&s.scope.exclude_bundles, &att.exclude],
            &qn,
            &who,
            qtype,
            &ColdBudget::new(&edge.dns.cold),
            &mut filter::Unread::default(),
        )
        .await;
        let excluded = match &scope {
            Scope::Excluded(b) => Some(&**b),
            _ => None,
        };
        let cant_tell: &[Arc<str>] = match &scope {
            Scope::Unknown(by) => by,
            _ => &[],
        };
        let qt = picket_wire::types::TypeText(qtype).to_string();
        let calls_for_type = qtype != picket_wire::types::rtype::ANY
            && s.scope.qtypes.iter().any(|t| t.eq_ignore_ascii_case(&qt));
        if !allowed && s.fail_mode == FailMode::Closed && calls_for_type {
            for b in cant_tell {
                if !unchecked.iter().any(|u| *u == **b) {
                    unchecked.push(b.to_string());
                }
            }
        }
        looks.push(json!({
            "provider": &*att.provider,
            "in_scope": !allowed && scope == Scope::In,
            "excluded_by": excluded,
            // Include bundles that can't tell: the provider isn't asked.
            "unchecked": cant_tell.iter().map(|b| &**b).collect::<Vec<_>>(),
            "calls_for_type": calls_for_type,
            "fail_mode": s.fail_mode,
        }));
    }
    out["lookups"] = json!(looks);
    out["decision"] = match &decided {
        Some(d) if d["step"] == 1 || d["step"] == 2 => json!("allow"),
        Some(_) if blocked => json!("block"),
        Some(_) => json!("rewrite"),
        None if !unchecked.is_empty() => json!("servfail"),
        None => json!("resolve"),
    };
    out["unchecked"] = json!(unchecked);
    out["decided_by"] = decided.unwrap_or(Value::Null);
    out["upstream_group"] = json!(&*profile.group);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_why_matches_actual_refusal_even_for_named_queries() {
        let why = refusal_why(Some(Refusal::GatewayUnverified), &Choice::NamedRefused);
        assert!(why.contains("gateway"), "unexpected why: {why}");
        assert!(
            why.ends_with("(DoH 403, DoT REFUSED, EDE 18)"),
            "unexpected wire suffix: {why}"
        );
        assert!(
            !why.contains("named profile"),
            "must not misattribute gateway refusal: {why}"
        );

        let plain = refusal_why(Some(Refusal::GatewayUnverified), &Choice::Refused);
        assert!(plain.contains("gateway"), "unexpected why: {plain}");
        assert!(
            plain.ends_with("(REFUSED, EDE 18)"),
            "unexpected wire suffix: {plain}"
        );

        let named = refusal_why(Some(Refusal::NamedNotPermitted), &Choice::NamedRefused);
        assert!(named.contains("named profile"), "unexpected why: {named}");
        assert!(
            named.ends_with("(DoH 403, DoT REFUSED, EDE 18)"),
            "unexpected wire suffix: {named}"
        );

        for r in Refusal::ALL {
            let text = refusal_why(Some(r), &Choice::NamedRefused);
            assert!(text.ends_with("(DoH 403, DoT REFUSED, EDE 18)"));
            if r != Refusal::NamedNotPermitted {
                assert!(
                    !text.contains("named profile"),
                    "refusal {r:?} should not claim named profile refusal: {text}"
                );
            }
        }
    }
}
