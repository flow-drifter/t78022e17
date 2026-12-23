//! Which settings apply (UI need A-10): what each feed format can hold, and which of a feed's
//! settings do something given its format and modes. Core says it, so a form shows only the
//! controls that act.
//!
//! - **Formats:** `adblock` holds DNS, IP and browser rules, redirects (`$dnsrewrite` with a
//!   record) and client rules (`$client`, `$ctag`); `hosts` holds DNS rules and redirects (a line
//!   mapping a name to an address that isn't a block address); `plain` holds DNS and IP rules;
//!   these three read bare names `exact` or with their subdomains (`format_options.domains_as`),
//!   and take or skip names with an invalid `xn--` label (`format_options.literal_punycode`); all
//!   but `hosts` take or ignore bare addresses (`format_options.bare_ips`); an `adblock` list's
//!   `$all`, `$document` and `$popup` rules may block in DNS too (`format_options.all_as_dns`, `important_all_as_dns`); a MISP
//!   warninglist holds DNS and IP entries and is reference data only; `suricata` holds the DNS
//!   and IP rules copied from Suricata rules (picket-rules `formats`, `misp`, `suricata`).
//! - **A feed's settings:** a policy option applies where the format can hold what it governs
//!   and the rule type it governs isn't dropped; a mode applies where the format produces its
//!   rule type; a format option applies where the format reads it.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Serialize;

use super::model::{FeedDef, FeedFormat, Mode, RuleType};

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
    /// Whether this format carries original Suricata signatures for `/lists/<bundle>.rules`.
    pub original_signatures: bool,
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
            &[
                "domains_as",
                "bare_ips",
                "literal_punycode",
                "all_as_dns",
                "important_all_as_dns",
            ],
        ),
        FeedFormat::Hosts => (vec![Dns], &["redirects"], &["domains_as", "literal_punycode"]),
        FeedFormat::Plain => (
            vec![Dns, Ip],
            &[],
            &["domains_as", "bare_ips", "literal_punycode"],
        ),
        FeedFormat::MispWarninglist => (vec![Dns, Ip], &[], &[]),
        FeedFormat::Suricata => (vec![Dns, Ip], &[], &[]),
    };
    FormatInfo {
        format,
        produces,
        policy_options: policy.iter().map(ToString::to_string).collect(),
        options: options
            .iter()
            .copied()
            .chain(["strict_hostnames"])
            .map(str::to_owned)
            .collect(),
        line_format: format != FeedFormat::MispWarninglist,
        reference_only: format == FeedFormat::MispWarninglist,
        original_signatures: format == FeedFormat::Suricata,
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
    out.insert(
        "modes.suricata".into(),
        if info.original_signatures {
            yes()
        } else {
            no(format!("A {name} list holds no Suricata signatures"))
        },
    );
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
    for (option, why) in [
        (
            "domains_as",
            format!("Each rule of a {name} list says which names it matches"),
        ),
        (
            "bare_ips",
            format!("A {name} list reads its addresses as its rules say"),
        ),
        (
            "literal_punycode",
            format!("A {name} list skips names that are not valid"),
        ),
        (
            "all_as_dns",
            format!("A {name} list holds no $all, $document or $popup rules"),
        ),
        (
            "important_all_as_dns",
            format!("A {name} list holds no $all, $document or $popup rules"),
        ),
    ] {
        let applies = if !info.options.iter().any(|o| o == option) {
            no(why)
        } else if option == "literal_punycode" && f.format_options.strict_hostnames {
            no("Strict hostnames refuses names that are not valid")
        } else if matches!(option, "all_as_dns" | "important_all_as_dns") && f.modes.dns.mode == Mode::Drop {
            no("The feed drops its DNS rules")
        } else {
            yes()
        };
        out.insert(format!("format_options.{option}"), applies);
    }
    out.insert("format_options.strict_hostnames".into(), yes());
    out
}
