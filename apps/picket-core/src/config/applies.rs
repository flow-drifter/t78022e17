//! Which settings apply (UI need A-10): what each feed format can hold, which of a feed's
//! settings do something given its format and modes, and which of a system profile's fields
//! Picket manages. Core says it, so a form shows only the controls that act and renders a
//! managed field read-only instead of offering an edit core refuses.
//!
//! - **Formats:** `adblock` holds DNS, IP and browser rules, redirects (`$dnsrewrite` with a
//!   record) and client rules (`$client`, `$ctag`); `hosts` holds DNS rules and redirects (a line
//!   mapping a name to an address that isn't a block address); `plain` holds DNS and IP rules
//!   and reads names `exact` or with their subdomains (`format_options.domains_as`); a MISP
//!   warninglist holds DNS and IP entries and is reference data only (picket-rules
//!   `formats`, `misp`).
//! - **A feed's settings:** a policy option applies where the format can hold what it governs
//!   and the rule type it governs isn't dropped; a mode applies where the format produces its
//!   rule type; `domains_as` applies to `plain` only.
//! - **Profiles:** the `dnssec-validator` profile has no bundles, trials, lookup providers or
//!   forward zones, keeps `query_log` none and `firewall.add_entries` false, and its `admitted_sources`
//!   are rendered from core's own addresses (config/validate.rs, edges/render.rs).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Serialize;

use super::model::{FeedDef, FeedFormat, Mode, ProfileDef, RuleType};
use super::system;

/// What a format can hold.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FormatInfo {
    pub format: FeedFormat,
    /// The rule types its entries can be.
    pub produces: Vec<RuleType>,
    /// The `rule_policy` options it can hold anything for.
    pub policy_options: Vec<String>,
    /// The `format_options` it reads.
    pub options: Vec<String>,
    /// Written or pasted line by line (a MISP warninglist is a JSON file: it comes by import).
    pub line_format: bool,
    /// Its entries are reference data only (a reference bundle's), never a block.
    pub reference_only: bool,
}

/// Every format (module docs).
pub fn formats() -> Vec<FormatInfo> {
    FeedFormat::ALL.iter().map(|&f| format_info(f)).collect()
}

/// What `format` can hold (module docs).
pub fn format_info(format: FeedFormat) -> FormatInfo {
    use RuleType::*;
    let (produces, policy, options): (Vec<RuleType>, &[&str], &[&str]) = match format {
        FeedFormat::Adblock => (
            vec![Dns, Ip, Browser],
            &["redirects", "client_rules", "browser_changes"],
            &[],
        ),
        FeedFormat::Hosts => (vec![Dns], &["redirects"], &[]),
        FeedFormat::Plain => (vec![Dns, Ip], &[], &["domains_as"]),
        FeedFormat::MispWarninglist => (vec![Dns, Ip], &[], &[]),
    };
    FormatInfo {
        format,
        produces,
        policy_options: policy.iter().map(|s| s.to_string()).collect(),
        options: options
            .iter()
            .copied()
            .chain(["strict_hostnames"])
            .map(str::to_owned)
            .collect(),
        line_format: format != FeedFormat::MispWarninglist,
        reference_only: format == FeedFormat::MispWarninglist,
    }
}

/// Whether a setting does something, and why not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Applies {
    pub applies: bool,
    /// Why it doesn't; null when it applies.
    pub reason: Option<String>,
}

fn yes() -> Applies {
    Applies {
        applies: true,
        reason: None,
    }
}

fn no(reason: impl Into<String>) -> Applies {
    Applies {
        applies: false,
        reason: Some(reason.into()),
    }
}

fn rule_type_name(t: RuleType) -> &'static str {
    match t {
        RuleType::Dns => "DNS",
        RuleType::Ip => "IP",
        RuleType::Browser => "browser",
    }
}

/// The settings of `f` that depend on its format and modes, by path (module docs).
pub fn feed(f: &FeedDef) -> BTreeMap<String, Applies> {
    let info = format_info(f.format);
    let name = f.format.as_str();
    let mode = |t: RuleType| match t {
        RuleType::Dns => f.modes.dns.mode,
        RuleType::Ip => f.modes.ip.mode,
        RuleType::Browser => f.modes.browser.mode,
    };
    let mut out = BTreeMap::new();
    for t in [RuleType::Dns, RuleType::Ip, RuleType::Browser] {
        let path = format!(
            "modes.{}",
            serde_json::to_value(t)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default()
        );
        out.insert(
            path,
            if info.produces.contains(&t) {
                yes()
            } else {
                no(format!("A {name} list holds no {} rules", rule_type_name(t)))
            },
        );
    }
    let policy = |option: &str, governs: RuleType, what: &str| {
        if !info.policy_options.iter().any(|o| o == option) {
            no(format!("A {name} list holds no {what}"))
        } else if mode(governs) == Mode::Drop {
            no(format!("The feed drops its {} rules", rule_type_name(governs)))
        } else {
            yes()
        }
    };
    out.insert(
        "rule_policy.redirects".into(),
        policy("redirects", RuleType::Dns, "redirects"),
    );
    out.insert(
        "rule_policy.client_rules".into(),
        policy("client_rules", RuleType::Dns, "client rules"),
    );
    out.insert(
        "rule_policy.browser_changes".into(),
        policy("browser_changes", RuleType::Browser, "browser rules"),
    );
    out.insert(
        "format_options.domains_as".into(),
        if info.options.iter().any(|o| o == "domains_as") {
            yes()
        } else {
            no(format!(
                "Only a plain list reads names one way or the other; a {name} list says it per rule"
            ))
        },
    );
    out.insert("format_options.strict_hostnames".into(), yes());
    out
}

/// A field Picket manages on a profile.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Managed {
    pub path: String,
    pub reason: String,
}

/// The fields of profile `id` that Picket manages (module docs); none for an ordinary profile.
pub fn profile(id: &str, _p: &ProfileDef) -> Vec<Managed> {
    if id != system::DNSSEC_PROFILE {
        return Vec::new();
    }
    let unfiltered = "The DNSSEC validator sees unfiltered answers, so it has none";
    [
        ("allow", unfiltered),
        ("block", unfiltered),
        ("trial_bundles", unfiltered),
        ("lookup_providers", unfiltered),
        ("forward_zones", unfiltered),
        (
            "query_log",
            "The DNSSEC validator's queries are core's own checks: they are never logged",
        ),
        (
            "firewall.add_entries",
            "The DNSSEC validator's answers open no firewall entries",
        ),
        (
            "admitted_sources",
            "Picket admits only core's own addresses to the DNSSEC validator",
        ),
    ]
    .into_iter()
    .map(|(path, reason)| Managed {
        path: path.into(),
        reason: reason.into(),
    })
    .collect()
}
