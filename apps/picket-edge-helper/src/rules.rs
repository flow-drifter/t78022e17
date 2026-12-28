//! The rules the helper keeps (edge-firewall.md §4 `apply`, `disable`/`enable`): validation of an
//! `apply` request into [`Desired`], and `<helper_dir>/rules.json`.
//!
//! The edge is untrusted as seen by the helper (README "Untrusted input"), so everything that
//! reaches `iptables-restore` or a set is checked here: interface names are plain kernel names
//! (no `+` wildcard, quotes or spaces). `rules.json` goes through the same validation when it is
//! read back, so a file that a bug or a full disk left oversized can't bypass the limits.

use std::collections::BTreeSet;

use picket_helper_api::helper::{ApplyRequest, IfName, InterfaceMode, RedirectCheck};
use picket_helper_api::{FwMode, TUNNEL_NETS};
use serde::{Deserialize, Serialize};

/// Most protected or redirect interfaces in one `apply`: core refuses more at save time
/// (`picket_helper_api::FIREWALL_INTERFACES`, decision record 0130).
pub const MAX_INTERFACES: usize = picket_helper_api::FIREWALL_INTERFACES;
pub const RULES_FILE: &str = "rules.json";
/// Largest `rules.json` read back (a full `apply` fits a 1 MiB frame).
pub const RULES_MAX: u64 = 4 << 20;

/// A validated `apply`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Desired {
    /// Protected interfaces, sorted by name.
    pub interfaces: Vec<(String, FwMode)>,
    /// The port-53 checks, interfaces sorted; an interface is in at most one.
    pub redirect: Vec<RedirectCheck>,
    /// True when UniFi's managed `PicketEdge:DNS-Ext:*` policies handle IPv4/IPv6 `:853`, so
    /// `PICKET-DNS6` omits `:853/tcp`. Defaults to `false` (fail-closed).
    pub unifi_dot_managed: bool,
}

pub(crate) fn truncate(s: &str) -> String {
    s.chars().take(40).collect()
}

impl Desired {
    pub fn from_request(r: &ApplyRequest) -> Result<Self, String> {
        if r.interfaces.len() > MAX_INTERFACES {
            return Err(format!("more than {MAX_INTERFACES} interfaces"));
        }
        let mut ifs: Vec<(String, FwMode)> = Vec::with_capacity(r.interfaces.len());
        for i in &r.interfaces {
            if !IfName::valid(&i.name) {
                return Err(format!("invalid interface name {:?}", truncate(&i.name)));
            }
            match ifs.iter().find(|(n, _)| n == &i.name) {
                Some((_, m)) if *m != i.mode => return Err(format!("interface {} listed twice", i.name)),
                Some(_) => {}
                None => ifs.push((i.name.clone(), i.mode)),
            }
        }
        ifs.sort_by(|a, b| a.0.cmp(&b.0));
        if r.redirect.len() > MAX_INTERFACES {
            return Err(format!("redirect: more than {MAX_INTERFACES} checks"));
        }
        let mut seen = BTreeSet::new();
        let mut redirect = Vec::with_capacity(r.redirect.len());
        for rd in &r.redirect {
            if rd.port == 0 {
                return Err("redirect: port 0".into());
            }
            let mut names = BTreeSet::new();
            for n in &rd.interfaces {
                if !IfName::valid(n) {
                    return Err(format!("redirect: invalid interface name {:?}", truncate(n)));
                }
                if !seen.insert(n.clone()) && !names.contains(n) {
                    return Err(format!("redirect: interface {} in two checks", truncate(n)));
                }
                names.insert(n.clone());
            }
            if seen.len() > MAX_INTERFACES {
                return Err(format!("redirect: more than {MAX_INTERFACES} interfaces"));
            }
            if rd.remote.len() > MAX_INTERFACES
                || rd.remote.iter().any(|r| {
                    !names.contains(&r.interface)
                        || r.nets.len() > TUNNEL_NETS
                        || r.nets.iter().any(|n| n.parse::<ipnet::IpNet>().is_err())
                })
            {
                return Err("redirect: invalid remote networks".into());
            }
            redirect.push(RedirectCheck {
                interfaces: names.into_iter().collect(),
                port: rd.port,
                remote: rd.remote.clone(),
            });
        }
        Ok(Self {
            interfaces: ifs,
            redirect,
            unifi_dot_managed: r.unifi_dot_managed,
        })
    }

    /// The normalised request, as persisted in `rules.json`.
    pub fn to_request(&self) -> ApplyRequest {
        ApplyRequest {
            interfaces: self
                .interfaces
                .iter()
                .map(|(n, m)| InterfaceMode {
                    name: n.clone(),
                    mode: *m,
                })
                .collect(),
            redirect: self.redirect.clone(),
            unifi_dot_managed: self.unifi_dot_managed,
        }
    }

    /// Redirect interfaces that get the IPv6 DNS reject (all of them), sorted.
    pub fn dns6_interfaces(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .redirect
            .iter()
            .flat_map(|r| r.interfaces.iter().cloned())
            .collect();
        v.sort();
        v
    }

    /// The interfaces whose traffic meets Picket's chains (`enforce` and `monitor`), sorted: each
    /// has its own kernel sets of per-device entries ([`picket_helper_api::helper::sets::pair_set`]).
    pub fn pair_interfaces(&self) -> Vec<IfName> {
        pair_interfaces(self.interfaces.iter().map(|(n, m)| (n.as_str(), *m)))
    }

    pub fn interface_modes(&self) -> Vec<InterfaceMode> {
        self.interfaces
            .iter()
            .map(|(n, m)| InterfaceMode {
                name: n.clone(),
                mode: *m,
            })
            .collect()
    }
}

/// Of `interfaces`, those with per-device sets: every one not `off`, sorted and once each.
pub fn pair_interfaces<'a>(interfaces: impl Iterator<Item = (&'a str, FwMode)>) -> Vec<IfName> {
    let mut v: Vec<IfName> = interfaces
        .filter(|(_, m)| *m != FwMode::Off)
        .filter_map(|(n, _)| IfName::new(n))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// `<helper_dir>/rules.json`: the last `apply` and the `disable` flag.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesFile {
    pub version: u32,
    pub disabled: bool,
    /// The local DNS bypass (`dns-bypass on`), kept across restarts until `dns-bypass off`.
    pub dns_bypass: bool,
    pub apply: Option<ApplyRequest>,
}

impl RulesFile {
    pub const VERSION: u32 = 2;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> ApplyRequest {
        ApplyRequest {
            interfaces: vec![InterfaceMode {
                name: "br0".into(),
                mode: FwMode::Enforce,
            }],
            redirect: vec![],
            unifi_dot_managed: false,
        }
    }

    #[test]
    fn interface_names_are_checked() {
        for bad in [
            "",
            "br+",
            "a b",
            "br0\"",
            "-x",
            "verylonginterface0",
            "br0;",
            "..",
            "eth\n0",
        ] {
            assert!(!IfName::valid(bad), "{bad:?}");
        }
        for good in ["br0", "eth4", "br10", "switch0.10", "wg_0", "vlan-1"] {
            assert!(IfName::valid(good), "{good}");
        }
    }

    #[test]
    fn conflicting_duplicate_interface_rejected() {
        let mut r = req();
        r.interfaces.push(InterfaceMode {
            name: "br0".into(),
            mode: FwMode::Monitor,
        });
        assert!(Desired::from_request(&r).is_err());
    }
}
