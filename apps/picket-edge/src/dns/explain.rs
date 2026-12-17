//! `picket-edge explain <name> [--type A] [--client IP] [--profile ID]` (edge.md §15): the full
//! ladder trace for a name with the bundle versions and the deciding rule, from the active state,
//! offline (no upstream or provider is called).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use serde_json::{Value, json};

use picket_api::logs::Refusal;
use picket_rules::matcher::Outcome;
use picket_wire::QName;
use picket_wire::types::rtype;

use super::filter::Who;
use super::profiles::Choice;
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
        Some(Refusal::GroupConflict) => "the client is in multiple Picket profile groups",
        Some(Refusal::TagConflict) => "the UniFi device has multiple Picket profile tags",
        Some(Refusal::DeviceUntagged) => "the adopted UniFi device has no Picket profile tag",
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
    let client: IpAddr = match args.get("client").and_then(Value::as_str) {
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(c) => c
            .parse()
            .map_err(|_| AdminError::bad_args(format!("bad client address {c:?}")))?,
    };
    let named = args.get("profile").and_then(Value::as_str);
    let active = edge.active();
    let Some(rt) = active.dns.clone() else {
        return Err(AdminError::new("not_ready", "no config is active yet"));
    };
    let src = client.to_canonical();
    // As a stream query would get it (no ingress interface).
    let r = super::assigned::resolve_arrived_in(
        &edge,
        &active,
        &rt,
        active.config_version.as_deref(),
        src,
        None,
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
    for id in &profile.cfg.block {
        let Some(b) = active.bundles.get(id) else {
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
        let s = json!({
            "step": 3, "bundle": id, "head": picket_api::ids::short_id(b.head()),
            "outcome": outcome_text(&d.outcome),
            "reason": d.reason.as_ref().map(|r| reason_json(b, r, &labels)),
            "cold": if cold.is_null() { json!(format!("{:?}", d.cold)) } else { cold },
        });
        if matches!(
            d.outcome,
            Outcome::Block | Outcome::Rewrite(_) | Outcome::HostMapping(_)
        ) {
            decided.get_or_insert_with(|| s.clone());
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
        let excluded = s
            .scope
            .exclude_bundles
            .iter()
            .chain(att.exclude.iter())
            .find(|b| super::filter::excluded_by(&active.bundles, b, &qn, &who, qtype));
        let included = [&s.scope.include_bundles, &att.include].iter().all(|l| {
            l.is_empty()
                || l.iter()
                    .any(|b| super::filter::in_bundle(&active.bundles, b, &qn, &who, qtype))
        });
        let qt = picket_wire::types::TypeText(qtype).to_string();
        looks.push(json!({
            "provider": &*att.provider,
            "in_scope": !allowed && excluded.is_none() && included,
            "excluded_by": excluded,
            "calls_for_type": s.scope.qtypes.iter().any(|t| t.eq_ignore_ascii_case(&qt)),
            "fail_mode": s.fail_mode,
        }));
    }
    out["lookups"] = json!(looks);
    out["decision"] = match &decided {
        Some(d) if d["step"] == 1 || d["step"] == 2 => json!("allow"),
        Some(d) => match &d["outcome"] {
            Value::String(s) if s == "block" => json!("block"),
            _ => json!("rewrite"),
        },
        None => json!("resolve"),
    };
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
