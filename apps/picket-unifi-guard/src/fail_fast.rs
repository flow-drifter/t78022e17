//! Lets the UniFi application's blocked HTTPS connections fail at once.
//!
//! `*raw` drops them without an answer, so each attempt waits for its timeout, and UniFi's Network
//! application sends the gateway no new firewall configuration meanwhile. One policy-routing rule
//! per family makes `connect()` itself fail, before there is a packet, for sockets of its user on
//! this gateway (`iif lo` never matches forwarded traffic).
//!
//! UniFi keeps no default route in the main table, but one table per WAN, which later rules lead to.
//! So the rule stands right after the one that looks up the main table for all traffic: LAN and other
//! local addresses are already decided by then, and what is left could only leave through a WAN.
//!
//! The rule only refuses. It looks up no route, and changes nothing in `*raw`, whose DROP decides
//! without it, so a gateway where it is missing or unsupported is as closed, only slower. It is
//! loaded only while `*raw` drops all of this traffic, and goes before its chains do: left behind, it
//! would cut the application off from its cloud. The kernel forgets it at a reboot.

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::check::run_ip;
use crate::config::{GuardConfig, Mode, Proto, ResolvedUids, lookup_system_user};
use crate::iptables::Family;

/// The account of UniFi's Network application.
const UNIFI_USER: &str = "unifi";
/// The port of the requests it waits for.
const PORT: u16 = 443;
/// Marks the rule as the guard's.
const PROTOCOL: &str = "88";
/// Seconds to wait for another run of the guard.
const LOCK_WAIT: u32 = 10;

/// The rule that refuses, with its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IpRule {
    pref: u32,
    uid: u32,
}

impl IpRule {
    /// The rule for `ip rule add` and `ip rule del`.
    fn args(self) -> String {
        format!(
            "pref {} iif lo ipproto tcp dport {PORT} uidrange {uid}-{uid} unreachable protocol {PROTOCOL}",
            self.pref,
            uid = self.uid
        )
    }

    /// A rule of `ip -j rule show`, if it is the guard's: the same in every part, and no other part.
    fn parse(v: &Value) -> Option<Self> {
        let number = |name: &str| v[name].as_u64().and_then(|n| u32::try_from(n).ok());
        let rule = Self {
            pref: number("priority")?,
            uid: number("uid_start")?,
        };
        let mut v = v.clone();
        // Newer releases of `ip` add it.
        if v["dport_mask"] == "0xffff" {
            v.as_object_mut()?.remove("dport_mask");
        }
        let ours = json!({
            "priority": rule.pref, "src": "all", "iif": "lo", "uid_start": rule.uid, "uid_end": rule.uid,
            "ipproto": "tcp", "dport": PORT, "action": "unreachable", "protocol": PROTOCOL,
        });
        (v == ours).then_some(rule)
    }
}

/// The preference right after the rule that looks up the main table for all traffic, if no other
/// rule has it.
fn place(rules: &[Value]) -> Option<u32> {
    let all_to_main = |r: &Value| {
        let mut r = r.clone();
        if let Some(parts) = r.as_object_mut() {
            // Who added it doesn't matter.
            parts.remove("protocol");
            parts.remove("priority");
        }
        r == json!({"src": "all", "table": "main"})
    };
    let main = rules.iter().position(all_to_main)?;
    let pref = u32::try_from(rules[main]["priority"].as_u64()?).ok()? + 1;
    let next = rules[main + 1..].iter().find(|r| IpRule::parse(r).is_none());
    next.is_none_or(|r| r["priority"].as_u64() > Some(pref.into()))
        .then_some(pref)
}

/// Whether blocked connections of the application fail at once.
#[derive(Debug, PartialEq, Eq)]
pub enum FailFast {
    On,
    /// Not wanted here, and why.
    Off(String),
    /// Wanted, but the rule can't be used or isn't as it should be.
    Failed(String),
    /// Not wanted, but still loaded.
    Left(String),
}

/// The user whose connections `*raw` drops without exception, or why there is none.
fn refused_uid(
    cfg: &GuardConfig,
    uids: &ResolvedUids,
    family: Family,
    unifi_uid: Option<u32>,
) -> std::result::Result<u32, FailFast> {
    let off = |why: &str| Err(FailFast::Off(why.to_string()));
    if cfg.mode != Mode::Enforce {
        return off("the guard doesn't enforce its rules");
    }
    if cfg.check.probe_user == UNIFI_USER {
        return off("check.probe_user is unifi, whose probes must reach *raw");
    }
    let Some(uid) = unifi_uid else {
        return off("there is no user unifi");
    };
    if uid == 0 {
        // The kernel's source checks of incoming packets look routes up as root.
        return Err(FailFast::Failed("the user unifi is root".to_string()));
    }
    let allowed = cfg.unifi.extra_allow.iter().enumerate().any(|(idx, rule)| {
        uids.extra_uids.get(&idx) == Some(&uid)
            && rule.dst.addr().is_ipv4() == (family == Family::V4)
            && matches!(rule.proto, Proto::All | Proto::Tcp)
            && rule.dport.is_none_or(|port| port == PORT)
    });
    if uid == uids.picket_uid || allowed {
        return off("the configuration allows the user unifi HTTPS connections");
    }
    Ok(uid)
}

type Ip<'a> = &'a mut dyn FnMut(&str) -> Result<String>;

/// Runs `ip` for `family`, with its arguments separated by spaces.
fn ip(family: Family) -> impl FnMut(&str) -> Result<String> {
    move |args| {
        let flag = if family == Family::V4 { "-4" } else { "-6" };
        run_ip(&[flag].into_iter().chain(args.split(' ')).collect::<Vec<_>>())
    }
}

/// The kernel's rules, in their order. None if it has no policy routing for the family.
fn list(ip: Ip<'_>) -> Result<Vec<Value>> {
    let out = match ip("-j rule show") {
        Err(err) if format!("{err:#}").contains("not supported") => return Ok(Vec::new()),
        out => out?,
    };
    serde_json::from_str(&out).context("cannot read `ip -j rule show`")
}

/// Loads the rule for `uid` in its place, and removes the guard's others.
fn load(ip: Ip<'_>, rules: &[Value], uid: Option<u32>) -> Result<()> {
    let want = uid.and_then(|uid| {
        Some(IpRule {
            pref: place(rules)?,
            uid,
        })
    });
    let have: Vec<IpRule> = rules.iter().filter_map(IpRule::parse).collect();
    for rule in have.iter().filter(|r| Some(**r) != want) {
        ip(&format!("rule del {}", rule.args()))?;
    }
    let Some(want) = want else {
        if uid.is_some() {
            bail!("no room right after a routing rule that looks up the main table for all traffic");
        }
        return Ok(());
    };
    if !have.contains(&want) {
        ip(&format!("rule add {}", want.args()))?;
        // An older kernel ignores the parts it doesn't know, and would refuse more than it should.
        if !list(ip)?.iter().any(|r| IpRule::parse(r) == Some(want)) {
            ip(&format!("rule del {}", want.args()))?;
            bail!("the kernel or `ip` doesn't support the routing rule");
        }
    }
    Ok(())
}

/// Brings the rule of `family` in line with the configuration, or only looks at it unless `change`.
/// `raw_drops` says whether the guard's `*raw` chains of that family are loaded.
pub fn sync(
    cfg: &GuardConfig,
    uids: &ResolvedUids,
    family: Family,
    raw_drops: bool,
    change: bool,
) -> FailFast {
    let wanted = if raw_drops {
        match lookup_system_user(UNIFI_USER) {
            Ok(user) => refused_uid(cfg, uids, family, user.map(|(uid, _)| uid)),
            Err(err) => Err(FailFast::Failed(format!("{err:#}"))),
        }
    } else {
        // An error of its own already.
        Err(FailFast::Off("the *raw chains aren't as configured".to_string()))
    };
    sync_with(&mut ip(family), wanted, change)
}

fn sync_with(ip: Ip<'_>, wanted: std::result::Result<u32, FailFast>, change: bool) -> FailFast {
    let rules = match (list(ip), &wanted) {
        (Ok(rules), _) => rules,
        (Err(err), Ok(_)) => return FailFast::Failed(format!("{err:#}")),
        (Err(err), Err(_)) => return FailFast::Left(format!("cannot tell: {err:#}")),
    };
    let have: Vec<IpRule> = rules.iter().filter_map(IpRule::parse).collect();
    match wanted {
        Ok(uid) if change => load(ip, &rules, Some(uid))
            .map_or_else(|err| FailFast::Failed(format!("{err:#}")), |()| FailFast::On),
        Ok(uid) if place(&rules).is_some_and(|pref| have == [IpRule { pref, uid }]) => FailFast::On,
        Ok(_) => FailFast::Failed("its routing rule is missing or not in its place".to_string()),
        Err(why) if have.is_empty() => why,
        Err(why) if change => {
            load(ip, &rules, None).map_or_else(|err| FailFast::Left(format!("{err:#}")), |()| why)
        }
        Err(_) => FailFast::Left("run `check --repair`".to_string()),
    }
}

/// Removes the guard's rule of `family`.
pub fn remove(family: Family) -> Result<()> {
    remove_with(&mut ip(family))
        .with_context(|| format!("cannot remove the {} routing rule (`ip rule`)", family.label()))
}

fn remove_with(ip: Ip<'_>) -> Result<()> {
    let rules = list(ip)?;
    load(ip, &rules, None)
}

/// Held while the `*raw` chains and the rule are changed together, so that two runs of the guard
/// can't leave the rule without the chains. A run that can't get it goes on: the chains matter more.
pub fn lock(state_path: &Path) -> Option<File> {
    let dir = state_path.parent()?;
    let file = File::open(dir)
        .inspect_err(|err| eprintln!("WARNING: cannot open {}: {err}", dir.display()))
        .ok()?;
    for _ in 0..LOCK_WAIT {
        match file.try_lock() {
            Ok(()) => return Some(file),
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_secs(1)),
            Err(std::fs::TryLockError::Error(err)) => {
                eprintln!("WARNING: cannot lock {}: {err}", dir.display());
                return None;
            }
        }
    }
    eprintln!("WARNING: another run of the guard is still changing the firewall; going on");
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::parse_config_str;

    /// The kernel's rules, as `ip` lists, adds and deletes them.
    struct Kernel {
        rules: Vec<Value>,
        /// Ignores ports and users, as before Linux 4.17.
        old: bool,
        fail: Option<&'static str>,
        error: &'static str,
    }

    /// UniFi's order: the main table, then one table for each WAN.
    fn unifi() -> Vec<Value> {
        vec![
            json!({"priority": 0, "src": "all", "table": "local"}),
            json!({"priority": 9000, "src": "all", "fwmark": "0x1", "table": "main"}),
            json!({"priority": 32000, "src": "all", "table": "main", "protocol": "static"}),
            json!({"priority": 32500, "src": "all", "table": "201"}),
            json!({"priority": 32501, "src": "all", "table": "202"}),
        ]
    }

    fn rule(pref: u32, uid: u32) -> Value {
        json!({"priority": pref, "src": "all", "iif": "lo", "uid_start": uid, "uid_end": uid,
               "ipproto": "tcp", "dport": 443, "action": "unreachable", "protocol": "88"})
    }

    impl Kernel {
        fn new() -> Self {
            Self {
                rules: unifi(),
                old: false,
                fail: None,
                error: "No buffer space available",
            }
        }

        /// The kernel keeps rules by preference, a new one after those with the same.
        fn add(&mut self, rule: Value) {
            assert!(!self.rules.contains(&rule), "File exists");
            let pref = rule["priority"].as_u64();
            let at = self.rules.partition_point(|r| r["priority"].as_u64() <= pref);
            self.rules.insert(at, rule);
        }

        fn run(&mut self, args: &str) -> Result<String> {
            if self.fail.is_some_and(|f| args.starts_with(f)) {
                bail!("RTNETLINK answers: {}", self.error);
            }
            if args == "-j rule show" {
                return Ok(Value::from(self.rules.clone()).to_string());
            }
            let words: Vec<&str> = args.split(' ').collect();
            let uid = words[11].split_once('-').unwrap().0.parse().unwrap();
            let mut rule = rule(words[3].parse().unwrap(), uid);
            assert_eq!(args[9..], IpRule::parse(&rule).unwrap().args());
            if self.old {
                for part in ["uid_start", "uid_end", "ipproto", "dport"] {
                    rule.as_object_mut().unwrap().remove(part);
                }
            }
            if words[1] == "add" {
                self.add(rule);
            } else {
                let at = self.rules.iter().position(|r| *r == rule);
                self.rules.remove(at.context("No such file or directory")?);
            }
            Ok(String::new())
        }

        fn sync(&mut self, wanted: std::result::Result<u32, FailFast>, change: bool) -> FailFast {
            sync_with(&mut |args| self.run(args), wanted, change)
        }

        /// The rules in their order, each as its place in the kernel and its preference.
        fn with(rules: &[Value]) -> Vec<Value> {
            let mut k = Self::new();
            rules.iter().for_each(|r| k.add(r.clone()));
            k.rules
        }
    }

    fn off() -> std::result::Result<u32, FailFast> {
        Err(FailFast::Off("monitor".into()))
    }

    #[test]
    fn the_rule_stands_right_after_the_main_table_and_is_put_back_there() {
        let mut k = Kernel::new();
        assert!(matches!(k.sync(Ok(114), false), FailFast::Failed(_)));
        assert_eq!(k.rules, unifi(), "a check without --repair changes nothing");
        for _ in 0..2 {
            assert_eq!(k.sync(Ok(114), true), FailFast::On);
            assert_eq!(k.sync(Ok(114), false), FailFast::On);
            assert_eq!(k.rules, Kernel::with(&[rule(32001, 114)]));
        }
        // UniFi moved its rules.
        k.rules[2]["priority"] = json!(32100);
        k.rules.sort_by_key(|r| r["priority"].as_u64());
        assert!(matches!(k.sync(Ok(114), false), FailFast::Failed(_)));
        assert_eq!(k.sync(Ok(114), true), FailFast::On);
        assert!(k.rules.contains(&rule(32101, 114)) && !k.rules.contains(&rule(32001, 114)));
        // The user has another ID after a UniFi update.
        assert_eq!(k.sync(Ok(115), true), FailFast::On);
        assert!(k.rules.contains(&rule(32101, 115)) && !k.rules.contains(&rule(32101, 114)));
        // The new rule of a newer `ip` is the same one.
        let at = k.rules.iter().position(|r| *r == rule(32101, 115)).unwrap();
        k.rules[at]["dport_mask"] = json!("0xffff");
        assert_eq!(k.sync(Ok(115), false), FailFast::On);
    }

    #[test]
    fn without_a_place_after_the_main_table_there_is_no_rule() {
        // Before UniFi has set its own up, the kernel's default leaves no room.
        let boot = vec![
            json!({"priority": 0, "src": "all", "table": "local"}),
            json!({"priority": 32766, "src": "all", "table": "main"}),
            json!({"priority": 32767, "src": "all", "table": "default"}),
        ];
        let no_main = vec![unifi()[1].clone(), unifi()[3].clone()];
        for rules in [boot, no_main] {
            let mut k = Kernel::new();
            k.rules.clone_from(&rules);
            assert!(matches!(k.sync(Ok(114), true), FailFast::Failed(_)));
            assert_eq!(k.rules, rules);
            // One that lost its place goes too.
            k.add(rule(40000, 114));
            assert!(matches!(k.sync(Ok(114), true), FailFast::Failed(_)));
            assert_eq!(k.rules, rules);
        }
    }

    #[test]
    fn it_goes_when_unwanted_and_others_stay() {
        // Alike but for one part more or another value.
        let mut marked = rule(32001, 114);
        marked["fwmark"] = json!("0x2");
        let mut other = rule(32300, 114);
        other["protocol"] = json!("static");
        let others = Kernel::with(&[marked, other]);
        let mut k = Kernel::new();
        k.rules.clone_from(&others);
        k.add(rule(32400, 114));
        assert!(matches!(k.sync(off(), false), FailFast::Left(_)));
        k.fail = Some("rule del");
        assert!(matches!(k.sync(off(), true), FailFast::Left(_)));
        remove_with(&mut |args| k.run(args)).unwrap_err();
        k.fail = None;
        assert_eq!(k.sync(off(), true), FailFast::Off("monitor".into()));
        assert_eq!(k.rules, others);
        k.add(rule(32400, 114));
        remove_with(&mut |args| k.run(args)).unwrap();
        assert_eq!(k.rules, others);
        assert_eq!(k.sync(off(), true), FailFast::Off("monitor".into()));
    }

    #[test]
    fn a_kernel_without_support_keeps_no_rule_and_an_unreadable_list_is_an_error() {
        let mut k = Kernel::new();
        k.old = true;
        let FailFast::Failed(why) = k.sync(Ok(114), true) else {
            panic!("on");
        };
        assert!(why.contains("doesn't support"), "{why}");
        assert_eq!(k.rules, unifi());
        k.fail = Some("-j rule show");
        k.error = "Operation not supported";
        assert!(matches!(k.sync(Ok(114), true), FailFast::Failed(_)));
        assert_eq!(k.sync(off(), true), FailFast::Off("monitor".into()));
        remove_with(&mut |args| k.run(args)).unwrap();
        // A rule may be loaded, so nothing goes on as if there were none.
        k.error = "No buffer space available";
        assert!(matches!(k.sync(off(), true), FailFast::Left(_)));
        remove_with(&mut |args| k.run(args)).unwrap_err();
        assert_eq!(k.rules, unifi());
    }

    #[test]
    fn only_traffic_raw_drops_without_exception_is_refused() {
        let uid = |json: &str, extra: &[(usize, u32)], family, unifi| {
            let cfg = parse_config_str(json).unwrap();
            let uids = ResolvedUids {
                picket_uid: 880,
                ntp_uid: None,
                extra_uids: BTreeMap::from_iter(extra.iter().copied()),
            };
            refused_uid(&cfg, &uids, family, unifi)
        };
        let enforce = r#"{"mode": "enforce"}"#;
        assert_eq!(uid(enforce, &[], Family::V4, Some(114)), Ok(114));
        assert!(uid(enforce, &[], Family::V4, None).is_err());
        assert!(uid(enforce, &[], Family::V4, Some(0)).is_err());
        assert!(uid(enforce, &[], Family::V4, Some(880)).is_err());
        let probe = r#"{"mode": "enforce", "check": {"probe_user": "unifi"}}"#;
        assert!(uid(probe, &[], Family::V4, Some(114)).is_err());
        assert!(uid(r#"{"mode": "monitor"}"#, &[], Family::V4, Some(114)).is_err());

        for (rule, v4, v6) in [
            (
                r#""dst": "198.51.100.10/32", "proto": "tcp", "dport": 443"#,
                false,
                true,
            ),
            (r#""dst": "0.0.0.0/0""#, false, true),
            (r#""dst": "2001:db8::/32", "proto": "tcp""#, true, false),
            (
                r#""dst": "198.51.100.10/32", "proto": "tcp", "dport": 22"#,
                true,
                true,
            ),
            (
                r#""dst": "198.51.100.10/32", "proto": "udp", "dport": 443"#,
                true,
                true,
            ),
        ] {
            let json = format!(
                r#"{{"mode": "enforce", "unifi": {{"extra_allow": [{{"user": "unifi", {rule}}}]}}}}"#
            );
            assert_eq!(
                uid(&json, &[(0, 114)], Family::V4, Some(114)).is_ok(),
                v4,
                "{rule}"
            );
            assert_eq!(
                uid(&json, &[(0, 114)], Family::V6, Some(114)).is_ok(),
                v6,
                "{rule}"
            );
            // Another user's exception.
            assert_eq!(uid(&json, &[(0, 7)], Family::V4, Some(114)), Ok(114), "{rule}");
        }
    }
}
