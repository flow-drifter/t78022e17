//! The `dns` presets: `quad9`, `cloudflare-security` and `nextdns`. Each builds what the
//! service's answers mean (its rules, query type and self-test); the servers are a shared upstream
//! group the provider names (`servers: {"group": …}`), which core's group presets of the same ids
//! build (#11, #12). Sources: `README.md` beside this file.
//!
//! [`quad9_config`], [`cloudflare_security_config`] and [`nextdns_config`] build the whole config
//! as it runs, the servers listed, as core expands a provider's group (the module's examples and
//! tests).

use anyhow::{Context as _, bail};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use picket_provider_sdk::lookup::{Category, Preset};

/// The hourly schedule the presets fill in.
pub const HOURLY: &str = "0 * * * *";

/// Quad9's resolvers.
pub const QUAD9_SERVERS: [&str; 4] = ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"];
pub const QUAD9_TLS_HOST: &str = "dns.quad9.net";
/// Cloudflare's malware-blocking resolvers ("1.1.1.1 for Families", Block malware).
pub const CLOUDFLARE_SECURITY_SERVERS: [&str; 4] = [
    "1.1.1.2",
    "1.0.0.2",
    "2606:4700:4700::1112",
    "2606:4700:4700::1002",
];
/// Their TLS name, for DoT and DoH alike (DoH path `/dns-query`).
pub const CLOUDFLARE_SECURITY_TLS_HOST: &str = "security.cloudflare-dns.com";
/// NextDNS's anycast resolvers.
pub const NEXTDNS_SERVERS: [&str; 4] = ["45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"];

/// The presets offer DoT and DoH only (plain DNS isn't offered).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Encrypted {
    #[default]
    Dot,
    Doh,
}

impl Encrypted {
    fn as_str(self) -> &'static str {
        match self {
            Self::Dot => "dot",
            Self::Doh => "doh",
        }
    }
}

/// `quad9` preset parameters: none (the servers come from the provider's group).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Quad9PresetParams {}

/// `cloudflare-security` preset parameters: none (the servers come from the provider's group).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloudflareSecurityPresetParams {}

/// `nextdns` preset parameters (the profile is the group's: core's `nextdns` group preset).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NextDnsPresetParams {
    /// A name on the profile's denylist, checked hourly (catches the free plan's monthly limit,
    /// past which NextDNS answers without filtering).
    #[serde(default)]
    pub self_test: Option<String>,
}

/// A NextDNS profile's servers, as core's `nextdns` group preset builds them ([`nextdns_config`]).
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct NextDnsParams {
    /// The NextDNS configuration ID (e.g. `abc123`).
    #[schemars(regex(pattern = r"^[A-Za-z0-9]{1,32}$"))]
    pub profile: String,
    /// `dot` (default) or `doh`.
    #[serde(default)]
    pub transport: Encrypted,
    /// A name on the profile's denylist, checked hourly (catches the free plan's monthly limit,
    /// past which NextDNS answers without filtering).
    #[serde(default)]
    pub self_test: Option<String>,
}

fn params<T: for<'de> Deserialize<'de> + Default>(v: &Value) -> anyhow::Result<T> {
    if v.is_null() {
        return Ok(T::default());
    }
    serde_json::from_value(v.clone()).context("invalid preset parameters")
}

/// Stable 32-lowercase-hex rule UUIDs for bundled presets.
pub const QUAD9_BLOCKED_RULE_ID: &str = "d0a90000000040008000000000000001";
pub const QUAD9_CENSORED_RULE_ID: &str = "d0a90000000040008000000000000002";
pub const QUAD9_FILTERED_RULE_ID: &str = "d0a90000000040008000000000000003";
pub const QUAD9_NXDOMAIN_NO_SOA_RULE_ID: &str = "d0a90000000040008000000000000004";
pub const CLOUDFLARE_SECURITY_BLOCKED_RULE_ID: &str = "cf5ec000000040008000000000000001";
pub const NEXTDNS_BLOCKED_RULE_ID: &str = "aecd0000000040008000000000000001";
pub const NEXTDNS_SINKHOLE_RULE_ID: &str = "aecd0000000040008000000000000002";

/// What the `quad9` preset builds: Quad9's rules, query type and self-test.
pub fn quad9_preset() -> Value {
    json!({
        "qtype": "A",
        "rules": [
            {"id": QUAD9_BLOCKED_RULE_ID, "reason": "Blocked (EDE 15)", "when": {"ede": [15]}, "verdict": "block"},
            {"id": QUAD9_CENSORED_RULE_ID, "reason": "Censored (EDE 16)", "when": {"ede": [16]}, "verdict": "block"},
            {"id": QUAD9_FILTERED_RULE_ID, "reason": "Filtered (EDE 17)", "when": {"ede": [17]}, "verdict": "block"},
            {"id": QUAD9_NXDOMAIN_NO_SOA_RULE_ID, "reason": "NXDOMAIN without SOA", "when": {"rcode": ["NXDOMAIN"], "soa": false, "ede": "none"}, "verdict": "unknown"}
        ],
        "self_test": {"name": "isitblocked.org", "expect": "block", "cron": HOURLY}
    })
}

/// The whole `quad9` config as it runs: [`quad9_preset`] with Quad9's servers, as core expands
/// a `quad9` group (for DoH: the same servers with path `/dns-query`).
pub fn quad9_config(t: Encrypted) -> Value {
    let servers: Vec<Value> = QUAD9_SERVERS
        .iter()
        .map(|ip| match t {
            Encrypted::Dot => json!({"ip": ip, "tls_host": QUAD9_TLS_HOST}),
            Encrypted::Doh => json!({"ip": ip, "tls_host": QUAD9_TLS_HOST, "path": "/dns-query"}),
        })
        .collect();
    let mut cfg = quad9_preset();
    cfg["transport"] = json!(t.as_str());
    cfg["servers"] = Value::Array(servers);
    cfg
}

fn build_quad9(v: &Value) -> anyhow::Result<(Value, Option<Category>)> {
    let _: Quad9PresetParams = params(v)?;
    Ok((quad9_preset(), Some(Category::Security)))
}

/// What the `cloudflare-security` preset builds: its rule, query type and self-test. A blocked
/// name's A answer is NOERROR with `0.0.0.0` and EDE 16 *Censored*, which Cloudflare uses for
/// malware and phishing rather than for legal blocks, so EDE 16 is a block here, never a rule of
/// its own to turn off. EDE 15 and 17 are blocks too. An answer without one of these is Clean, as
/// the unfiltered resolver's would be.
pub fn cloudflare_security_preset() -> Value {
    json!({
        "qtype": "A",
        "rules": [
            {"id": CLOUDFLARE_SECURITY_BLOCKED_RULE_ID, "reason": "Blocked (EDE 15, 16, or 17)", "when": {"ede": [15, 16, 17]}, "verdict": "block"}
        ],
        "self_test": {"name": "malware.testcategory.com", "expect": "block", "cron": HOURLY}
    })
}

/// A whole `cloudflare-security` config as it runs: [`cloudflare_security_preset`] with
/// Cloudflare's four malware-blocking resolvers over one transport, for the module's examples and
/// tests. Core's `cloudflare-security` group gives the four over DoT and DoH to 1.1.1.2.
pub fn cloudflare_security_config(t: Encrypted) -> Value {
    let servers: Vec<Value> = CLOUDFLARE_SECURITY_SERVERS
        .iter()
        .map(|ip| match t {
            Encrypted::Dot => json!({"ip": ip, "tls_host": CLOUDFLARE_SECURITY_TLS_HOST}),
            Encrypted::Doh => {
                json!({"ip": ip, "tls_host": CLOUDFLARE_SECURITY_TLS_HOST, "path": "/dns-query"})
            }
        })
        .collect();
    let mut cfg = cloudflare_security_preset();
    cfg["transport"] = json!(t.as_str());
    cfg["servers"] = Value::Array(servers);
    cfg
}

fn build_cloudflare_security(v: &Value) -> anyhow::Result<(Value, Option<Category>)> {
    let _: CloudflareSecurityPresetParams = params(v)?;
    Ok((cloudflare_security_preset(), Some(Category::Security)))
}

/// What the `nextdns` preset builds: NextDNS's rules and query type, and the self-test when a
/// name is given.
pub fn nextdns_preset(self_test: Option<&str>) -> anyhow::Result<Value> {
    let mut cfg = json!({
        "qtype": "A",
        "rules": [
            {"id": NEXTDNS_BLOCKED_RULE_ID, "reason": "Blocked (EDE 15, 16, or 17)", "when": {"ede": [15, 16, 17]}, "verdict": "block"},
            {"id": NEXTDNS_SINKHOLE_RULE_ID, "reason": "Sinkholed (0.0.0.0 or ::)", "when": {"answers_in": ["0.0.0.0", "::"]}, "verdict": "block"}
        ]
    });
    if let Some(name) = self_test.map(str::trim).filter(|n| !n.is_empty()) {
        let Some(name) = picket_provider_sdk::lookup::check_name(name) else {
            bail!("self_test: a name of letters, digits, hyphens and underscores");
        };
        cfg["self_test"] = json!({"name": name, "expect": "block", "cron": HOURLY});
    }
    Ok(cfg)
}

/// The whole `nextdns` config for a profile as it runs: [`nextdns_preset`] with the profile's
/// servers, as core expands a `nextdns` group.
pub fn nextdns_config(p: &NextDnsParams) -> anyhow::Result<Value> {
    let profile = p.profile.trim();
    if profile.is_empty() || profile.len() > 32 || !profile.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!("profile: the NextDNS configuration ID, letters and digits");
    }
    let profile = profile.to_ascii_lowercase();
    let servers: Vec<Value> = NEXTDNS_SERVERS
        .iter()
        .map(|ip| match p.transport {
            Encrypted::Dot => json!({"ip": ip, "tls_host": format!("{profile}.dns.nextdns.io")}),
            Encrypted::Doh => json!({"ip": ip, "tls_host": "dns.nextdns.io", "path": format!("/{profile}")}),
        })
        .collect();
    let mut cfg = nextdns_preset(p.self_test.as_deref())?;
    cfg["transport"] = json!(p.transport.as_str());
    cfg["servers"] = Value::Array(servers);
    Ok(cfg)
}

fn build_nextdns(v: &Value) -> anyhow::Result<(Value, Option<Category>)> {
    let p: NextDnsPresetParams = params(v)?;
    Ok((nextdns_preset(p.self_test.as_deref())?, Some(Category::Mixed)))
}

/// The presets.
pub fn presets() -> Vec<Preset> {
    vec![
        Preset {
            id: "quad9",
            title: "Quad9",
            description: "Asks Quad9 whether it blocks a name: known malware and phishing sites. Tests itself every hour.",
            params_schema: schemars::schema_for!(Quad9PresetParams),
            build: build_quad9,
        },
        Preset {
            id: "cloudflare-security",
            title: "Cloudflare Security",
            description: "Asks Cloudflare's malware-blocking resolver (1.1.1.2) whether it blocks a name: known malware and phishing sites. Tests itself every hour.",
            params_schema: schemars::schema_for!(CloudflareSecurityPresetParams),
            build: build_cloudflare_security,
        },
        Preset {
            id: "nextdns",
            title: "NextDNS",
            description: "Asks your NextDNS profile whether it blocks a name, with the filtering you set up at NextDNS. Tests itself every hour once you name a site on your denylist.",
            params_schema: schemars::schema_for!(NextDnsPresetParams),
            build: build_nextdns,
        },
    ]
}
