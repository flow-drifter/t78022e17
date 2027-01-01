//! Upstream and upstream-group presets (#12, decision record 0220 "Live defaults for upstreams
//! and groups"): what an upstream or a group inherits when it names one, as this release builds
//! it. A release that changes a service's addresses, TLS names or paths changes every upstream
//! and group that names the preset, field by field, where they didn't set the field themselves.
//!
//! - **Upstream presets** (`cloudflare`, `cloudflare-security`, `quad9`, `nextdns`): one resolver
//!   address of the
//!   service, by its stable slot (`v4a`, `v4b`, `v6a`, `v6b`), over DoT or DoH. They set
//!   `protocol`, `ip`, `port`, `tls_host`, `path` and `operator`. NextDNS takes the profile ID.
//! - **Group presets** (`cloudflare`, `cloudflare-security`, `quad9`, `nextdns`): the group's
//!   members, each an upstream
//!   preset under a stable slot, plus its strategy. A group that names one owns those members:
//!   upstreams `<group>--<slot>`, built from the members' presets (never stored, never edited on
//!   their own: [`super::net_live`]).
//!
//! Sources: Cloudflare's 1.1.1.1 docs (DoT `one.one.one.one`, DoH `cloudflare-dns.com`
//! `/dns-query`; its malware-blocking resolvers `security.cloudflare-dns.com`), Quad9's service addresses (`dns.quad9.net`, DoH `/dns-query`) and NextDNS's
//! anycast resolvers (DoT `<profile>.dns.nextdns.io`, DoH `dns.nextdns.io/<profile>`). The
//! `dns` lookup module's presets name the same services (`providers/lookup/dns`).

use anyhow::{Context as _, bail};
use picket_lookup_dns::presets::Encrypted;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The separator of an owned member's id (`<group>--<slot>`); no user id holds it.
pub const OWNED_SEP: &str = "--";
/// The longest slot a group preset uses.
pub const MAX_SLOT: usize = 8;
/// The longest id of a group that names a preset (its members' ids fit the 64-byte id limit).
pub const MAX_PRESET_GROUP_ID: usize = 64 - OWNED_SEP.len() - MAX_SLOT;

/// One resolver address of a service, by its stable slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    /// The first IPv4 address.
    #[default]
    V4a,
    /// The second IPv4 address.
    V4b,
    /// The first IPv6 address.
    V6a,
    /// The second IPv6 address.
    V6b,
}

impl Slot {
    const ALL: [Slot; 4] = [Slot::V4a, Slot::V4b, Slot::V6a, Slot::V6b];

    fn as_str(self) -> &'static str {
        match self {
            Self::V4a => "v4a",
            Self::V4b => "v4b",
            Self::V6a => "v6a",
            Self::V6b => "v6b",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::V4a => 0,
            Self::V4b => 1,
            Self::V6a => 2,
            Self::V6b => 3,
        }
    }
}

fn transport_str(t: Encrypted) -> &'static str {
    match t {
        Encrypted::Dot => "dot",
        Encrypted::Doh => "doh",
    }
}

/// A service the presets know.
struct Service {
    id: &'static str,
    title: &'static str,
    /// Who runs it (the upstreams' `operator`): Cloudflare runs both of its services.
    operator: &'static str,
    addrs: [&'static str; 4],
}

const CLOUDFLARE: Service = Service {
    id: "cloudflare",
    operator: "cloudflare",
    title: "Cloudflare",
    addrs: [
        "1.1.1.1",
        "1.0.0.1",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
    ],
};
const CLOUDFLARE_SECURITY: Service = Service {
    id: "cloudflare-security",
    operator: "cloudflare",
    title: "Cloudflare Security",
    addrs: picket_lookup_dns::presets::CLOUDFLARE_SECURITY_SERVERS,
};
const QUAD9: Service = Service {
    id: "quad9",
    operator: "quad9",
    title: "Quad9",
    addrs: picket_lookup_dns::presets::QUAD9_SERVERS,
};
const NEXTDNS: Service = Service {
    id: "nextdns",
    operator: "nextdns",
    title: "NextDNS",
    addrs: picket_lookup_dns::presets::NEXTDNS_SERVERS,
};

/// `cloudflare`, `cloudflare-security` and `quad9` upstream parameters.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceParams {
    /// `dot` (default) or `doh`.
    #[serde(default)]
    pub transport: Encrypted,
    /// Which of the service's addresses: `v4a` (default), `v4b`, `v6a` or `v6b`.
    #[serde(default)]
    pub address: Slot,
}

/// `nextdns` upstream parameters.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NextDnsParams {
    /// The NextDNS configuration ID (e.g. `abc123`).
    #[schemars(title = "NextDNS configuration ID", regex(pattern = r"^[A-Za-z0-9]{1,32}$"))]
    pub profile: String,
    /// `dot` (default) or `doh`.
    #[serde(default)]
    pub transport: Encrypted,
    /// Which of NextDNS's addresses: `v4a` (default), `v4b`, `v6a` or `v6b`.
    #[serde(default)]
    pub address: Slot,
}

/// `quad9` group parameters.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransportParams {
    /// `dot` (default) or `doh`.
    #[serde(default)]
    pub transport: Encrypted,
}

/// `nextdns` group parameters.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NextDnsGroupParams {
    /// The NextDNS configuration ID (e.g. `abc123`).
    #[schemars(title = "NextDNS configuration ID", regex(pattern = r"^[A-Za-z0-9]{1,32}$"))]
    pub profile: String,
    /// `dot` (default) or `doh`.
    #[serde(default)]
    pub transport: Encrypted,
}

/// `cloudflare` and `cloudflare-security` group parameters: none.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

/// A preset as `GET upstream-presets` and `GET upstream-group-presets` list it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct UpstreamPresetInfo {
    pub id: &'static str,
    pub title: &'static str,
    /// What it is, in a sentence or two for an admin.
    pub description: &'static str,
    /// The JSON schema of its parameters.
    pub params_schema: Value,
}

fn schema<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or(Value::Null)
}

fn params<T: for<'de> Deserialize<'de>>(v: &Value) -> anyhow::Result<T> {
    let v = if v.is_null() { json!({}) } else { v.clone() };
    serde_json::from_value(v).context("invalid preset parameters")
}

fn profile_of(p: &str) -> anyhow::Result<String> {
    let p = p.trim();
    if p.is_empty() || p.len() > 32 || !p.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!("profile: the NextDNS configuration ID, letters and digits");
    }
    Ok(p.to_ascii_lowercase())
}

/// The upstream presets.
pub fn upstream_presets() -> Vec<UpstreamPresetInfo> {
    vec![
        UpstreamPresetInfo {
            id: CLOUDFLARE.id,
            title: CLOUDFLARE.title,
            description: "One of Cloudflare's resolver addresses (1.1.1.1, 1.0.0.1 or IPv6).",
            params_schema: schema::<ServiceParams>(),
        },
        UpstreamPresetInfo {
            id: CLOUDFLARE_SECURITY.id,
            title: CLOUDFLARE_SECURITY.title,
            description: "One of Cloudflare's malware-blocking resolver addresses (1.1.1.2, 1.0.0.2 or IPv6).",
            params_schema: schema::<ServiceParams>(),
        },
        UpstreamPresetInfo {
            id: QUAD9.id,
            title: QUAD9.title,
            description: "One of Quad9's resolver addresses, over DNS over TLS or DNS over HTTPS.",
            params_schema: schema::<ServiceParams>(),
        },
        UpstreamPresetInfo {
            id: NEXTDNS.id,
            title: NEXTDNS.title,
            description: "One of your NextDNS profile's resolver addresses.",
            params_schema: schema::<NextDnsParams>(),
        },
    ]
}

/// The group presets.
pub fn group_presets() -> Vec<UpstreamPresetInfo> {
    vec![
        UpstreamPresetInfo {
            id: CLOUDFLARE.id,
            title: CLOUDFLARE.title,
            description: "1.1.1.1 and 1.0.0.1 over IPv4 and IPv6, by DNS over TLS, and DNS over HTTPS to 1.1.1.1. No filtering.",
            params_schema: schema::<NoParams>(),
        },
        UpstreamPresetInfo {
            id: CLOUDFLARE_SECURITY.id,
            title: CLOUDFLARE_SECURITY.title,
            description: "1.1.1.2 and 1.0.0.2 over IPv4 and IPv6, by DNS over TLS, and DNS over HTTPS to 1.1.1.2. Cloudflare answers names of known malware and phishing sites with 0.0.0.0 or ::.",
            params_schema: schema::<NoParams>(),
        },
        UpstreamPresetInfo {
            id: QUAD9.id,
            title: QUAD9.title,
            description: "Quad9's four resolvers (9.9.9.9, 149.112.112.112 and two IPv6 addresses). Quad9 refuses names of known malware and phishing sites.",
            params_schema: schema::<TransportParams>(),
        },
        UpstreamPresetInfo {
            id: NEXTDNS.id,
            title: NEXTDNS.title,
            description: "Your NextDNS profile's four resolvers, with the filtering you set up at NextDNS.",
            params_schema: schema::<NextDnsGroupParams>(),
        },
    ]
}

/// An upstream preset built: its fields (layer 2 of an upstream) and the name an owned member
/// built from it takes.
#[derive(Clone, Debug, PartialEq)]
pub struct BuiltUpstream {
    pub title: String,
    pub layer: Value,
    pub name: String,
}

fn endpoint(s: &Service, t: Encrypted, slot: Slot, profile: Option<&str>) -> BuiltUpstream {
    let ip = s.addrs[slot.index()];
    let (tls_host, path) = match (s.id, t, profile) {
        ("cloudflare", Encrypted::Dot, _) => ("one.one.one.one".to_string(), None),
        ("cloudflare", Encrypted::Doh, _) => {
            ("cloudflare-dns.com".to_string(), Some("/dns-query".to_string()))
        }
        ("cloudflare-security", t, _) => (
            picket_lookup_dns::presets::CLOUDFLARE_SECURITY_TLS_HOST.to_string(),
            (t == Encrypted::Doh).then(|| "/dns-query".to_string()),
        ),
        ("nextdns", Encrypted::Dot, Some(p)) => (format!("{p}.dns.nextdns.io"), None),
        ("nextdns", Encrypted::Doh, Some(p)) => ("dns.nextdns.io".to_string(), Some(format!("/{p}"))),
        (_, Encrypted::Dot, _) => (picket_lookup_dns::presets::QUAD9_TLS_HOST.to_string(), None),
        (_, Encrypted::Doh, _) => (
            picket_lookup_dns::presets::QUAD9_TLS_HOST.to_string(),
            Some("/dns-query".to_string()),
        ),
    };
    let port = match t {
        Encrypted::Dot => 853,
        Encrypted::Doh => 443,
    };
    let kind = match t {
        Encrypted::Dot => "DoT",
        Encrypted::Doh => "DoH",
    };
    BuiltUpstream {
        title: s.title.to_string(),
        name: format!("{} {kind} {ip}", s.title),
        layer: json!({
            "protocol": transport_str(t),
            "ip": ip,
            "port": port,
            "tls_host": tls_host,
            "path": path,
            "operator": s.operator,
            // None of these services answers a blocked name with a block page of its own: Quad9
            // says NXDOMAIN, NextDNS and Cloudflare's 1.1.1.2 0.0.0.0 and :: (sinkhole addresses
            // already), Cloudflare's 1.1.1.1 doesn't block.
            "block_page_ips": [],
        }),
    }
}

/// Builds the upstream preset `id` from `params`; an error when there is no such preset or its
/// parameters don't build.
pub fn build_upstream(id: &str, p: &Value) -> anyhow::Result<BuiltUpstream> {
    match id {
        "cloudflare" | "cloudflare-security" | "quad9" => {
            let s = match id {
                "cloudflare" => &CLOUDFLARE,
                "cloudflare-security" => &CLOUDFLARE_SECURITY,
                _ => &QUAD9,
            };
            let p: ServiceParams = params(p)?;
            Ok(endpoint(s, p.transport, p.address, None))
        }
        "nextdns" => {
            let p: NextDnsParams = params(p)?;
            let profile = profile_of(&p.profile)?;
            Ok(endpoint(&NEXTDNS, p.transport, p.address, Some(&profile)))
        }
        _ => bail!("there is no upstream preset {id:?}"),
    }
}

/// One member a group preset gives its group: its slot and the upstream preset it is built
/// from.
#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub slot: String,
    /// `{"id", "params"}` of an upstream preset.
    pub preset: Value,
}

/// A group preset built: its fields (layer 2 of a group) and its members, in order.
#[derive(Clone, Debug, PartialEq)]
pub struct BuiltGroup {
    pub title: String,
    pub layer: Value,
    pub members: Vec<Member>,
}

fn members(service: &str, t: Encrypted, profile: Option<&str>, prefix: bool) -> Vec<Member> {
    Slot::ALL
        .iter()
        .map(|slot| {
            let mut p = json!({"transport": transport_str(t), "address": slot.as_str()});
            if let Some(profile) = profile {
                p["profile"] = json!(profile);
            }
            Member {
                slot: if prefix {
                    format!("{}-{}", transport_str(t), slot.as_str())
                } else {
                    slot.as_str().to_string()
                },
                preset: json!({"id": service, "params": p}),
            }
        })
        .collect()
}

/// Builds the group preset `id` from `params`.
pub fn build_group(id: &str, p: &Value) -> anyhow::Result<BuiltGroup> {
    let layer = json!({"strategy": "fastest", "optimistic": true});
    match id {
        "cloudflare" | "cloudflare-security" => {
            let _: NoParams = params(p)?;
            let s = if id == "cloudflare" {
                &CLOUDFLARE
            } else {
                &CLOUDFLARE_SECURITY
            };
            // Four DoT addresses, and DoH to the first should DoT's port be blocked.
            let mut m = members(s.id, Encrypted::Dot, None, true);
            m.push(Member {
                slot: "doh-v4a".into(),
                preset: json!({"id": s.id, "params": {"transport": "doh", "address": "v4a"}}),
            });
            Ok(BuiltGroup {
                title: s.title.into(),
                layer,
                members: m,
            })
        }
        "quad9" => {
            let p: TransportParams = params(p)?;
            Ok(BuiltGroup {
                title: QUAD9.title.into(),
                layer,
                members: members("quad9", p.transport, None, false),
            })
        }
        "nextdns" => {
            let p: NextDnsGroupParams = params(p)?;
            let profile = profile_of(&p.profile)?;
            Ok(BuiltGroup {
                title: NEXTDNS.title.into(),
                layer,
                members: members("nextdns", p.transport, Some(&profile), false),
            })
        }
        _ => bail!("there is no upstream group preset {id:?}"),
    }
}

/// The id of the member `slot` of group `group`.
pub fn owned_id(group: &str, slot: &str) -> String {
    format!("{group}{OWNED_SEP}{slot}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_presets_build_endpoints() {
        let u = build_upstream("quad9", &json!({"transport": "doh", "address": "v4b"})).unwrap();
        assert_eq!(
            u.layer,
            json!({"protocol": "doh", "ip": "149.112.112.112", "port": 443, "tls_host": "dns.quad9.net",
                   "path": "/dns-query", "operator": "quad9", "block_page_ips": []})
        );
        assert_eq!(u.name, "Quad9 DoH 149.112.112.112");
        let n = build_upstream("nextdns", &json!({"profile": "AbC123"})).unwrap();
        assert_eq!(n.layer["tls_host"], "abc123.dns.nextdns.io");
        assert_eq!(n.layer["port"], 853);
        let d = build_upstream("nextdns", &json!({"profile": "abc123", "transport": "doh"})).unwrap();
        assert_eq!(
            (d.layer["tls_host"].as_str(), d.layer["path"].as_str()),
            (Some("dns.nextdns.io"), Some("/abc123"))
        );
        assert!(build_upstream("nextdns", &json!({})).is_err());
        assert!(build_upstream("nextdns", &json!({"profile": "a b"})).is_err());
        assert!(build_upstream("quad9", &json!({"bogus": 1})).is_err());
        assert!(build_upstream("nope", &Value::Null).is_err());
        let s = build_upstream(
            "cloudflare-security",
            &json!({"transport": "doh", "address": "v6b"}),
        )
        .unwrap();
        assert_eq!(
            s.layer,
            json!({"protocol": "doh", "ip": "2606:4700:4700::1002", "port": 443,
                   "tls_host": "security.cloudflare-dns.com", "path": "/dns-query",
                   "operator": "cloudflare", "block_page_ips": []})
        );
        assert_eq!(s.name, "Cloudflare Security DoH 2606:4700:4700::1002");
        let s = build_upstream("cloudflare-security", &Value::Null).unwrap();
        assert_eq!(
            (
                s.layer["ip"].as_str(),
                s.layer["port"].as_u64(),
                s.layer["path"].as_str()
            ),
            (Some("1.1.1.2"), Some(853), None)
        );
    }

    #[test]
    fn group_presets_give_members_by_slot() {
        let c = build_group("cloudflare", &Value::Null).unwrap();
        let slots: Vec<&str> = c.members.iter().map(|m| m.slot.as_str()).collect();
        assert_eq!(slots, ["dot-v4a", "dot-v4b", "dot-v6a", "dot-v6b", "doh-v4a"]);
        assert!(slots.iter().all(|s| s.len() <= MAX_SLOT));
        let s = build_group("cloudflare-security", &Value::Null).unwrap();
        assert_eq!(s.title, "Cloudflare Security");
        let built: Vec<(String, Value, Value)> = s
            .members
            .iter()
            .map(|m| {
                assert_eq!(m.preset["id"], "cloudflare-security");
                let b = build_upstream("cloudflare-security", &m.preset["params"]).unwrap();
                (m.slot.clone(), b.layer["ip"].clone(), b.layer["protocol"].clone())
            })
            .collect();
        assert_eq!(
            built,
            [
                ("dot-v4a".into(), json!("1.1.1.2"), json!("dot")),
                ("dot-v4b".into(), json!("1.0.0.2"), json!("dot")),
                ("dot-v6a".into(), json!("2606:4700:4700::1112"), json!("dot")),
                ("dot-v6b".into(), json!("2606:4700:4700::1002"), json!("dot")),
                ("doh-v4a".into(), json!("1.1.1.2"), json!("doh")),
            ]
        );
        assert!(build_group("cloudflare-security", &json!({"transport": "doh"})).is_err());
        let q = build_group("quad9", &json!({"transport": "doh"})).unwrap();
        assert_eq!(q.members.len(), 4);
        for m in &q.members {
            let b = build_upstream(m.preset["id"].as_str().unwrap(), &m.preset["params"]).unwrap();
            assert_eq!(b.layer["protocol"], "doh");
        }
        let n = build_group("nextdns", &json!({"profile": "abc123"})).unwrap();
        assert_eq!(n.members[0].preset["params"]["profile"], "abc123");
        assert!(build_group("nextdns", &json!({"transport": "dot"})).is_err());
        assert_eq!(owned_id("quad9", "v4a"), "quad9--v4a");
    }
}
