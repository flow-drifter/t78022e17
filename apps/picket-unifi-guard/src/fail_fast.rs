//! Removes the routing rule that earlier builds of the guard added.
//!
//! They refused the UniFi application's HTTPS connections with one policy-routing rule per family
//! and the action `unreachable`. UniFi's network service, `udapi-server`, can't read such a rule and
//! stops at its start, which leaves the gateway without any network. So the guard adds none, and
//! deletes one that is still there. Nothing leaves the gateway without it: `*raw` drops the same
//! connections.

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::check::run_ip;
use crate::iptables::Family;

/// Seconds to wait for another run of the guard.
const LOCK_WAIT: u32 = 10;

/// The arguments of `ip rule del` for a rule of `ip -j rule show`, if it is the guard's: the same in
/// every part, and no other part.
fn guard_rule(v: &Value) -> Option<String> {
    let (pref, uid) = (v["priority"].as_u64()?, v["uid_start"].as_u64()?);
    let mut v = v.clone();
    // Newer releases of `ip` add it.
    if v["dport_mask"] == "0xffff" {
        v.as_object_mut()?.remove("dport_mask");
    }
    let ours = json!({
        "priority": pref, "src": "all", "iif": "lo", "uid_start": uid, "uid_end": uid,
        "ipproto": "tcp", "dport": 443, "action": "unreachable", "protocol": "88",
    });
    (v == ours).then(|| {
        format!("pref {pref} iif lo ipproto tcp dport 443 uidrange {uid}-{uid} unreachable protocol 88")
    })
}

/// Removes the guard's rule of `family`, or fails if there is one unless `change`.
pub fn clear(family: Family, change: bool) -> Result<()> {
    let flag = if family == Family::V4 { "-4" } else { "-6" };
    let mut ip = |args: &str| run_ip(&[flag].into_iter().chain(args.split(' ')).collect::<Vec<_>>());
    clear_with(&mut ip, change).with_context(|| {
        format!(
            "{} routing rule of an earlier guard, with which UniFi's network service can't start",
            family.label()
        )
    })
}

fn clear_with(ip: &mut dyn FnMut(&str) -> Result<String>, change: bool) -> Result<()> {
    let out = match ip("-j rule show") {
        // The kernel has no policy routing for the family.
        Err(err) if format!("{err:#}").contains("not supported") => return Ok(()),
        out => out.context("cannot tell whether it is loaded")?,
    };
    let rules: Vec<Value> = serde_json::from_str(&out).context("cannot read `ip -j rule show`")?;
    for rule in rules.iter().filter_map(guard_rule) {
        if !change {
            bail!("still loaded; run `check --repair`");
        }
        ip(&format!("rule del {rule}")).context("cannot remove it")?;
    }
    Ok(())
}

/// [`clear`] for both families. Returns what failed.
pub fn clear_all(change: bool) -> Vec<String> {
    [Family::V4, Family::V6]
        .into_iter()
        .filter_map(|family| clear(family, change).err())
        .map(|err| format!("{err:#}"))
        .collect()
}

/// Held while the configuration is read and the firewall changed to it, so that a run of the guard
/// can't load an older one after another run. A run that can't get it goes on: the chains matter more.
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
    use super::*;

    fn rule(pref: u32) -> Value {
        json!({"priority": pref, "src": "all", "iif": "lo", "uid_start": 114, "uid_end": 114,
               "ipproto": "tcp", "dport": 443, "action": "unreachable", "protocol": "88"})
    }

    /// The kernel's rules after `clear_with`, which may only list and delete them.
    fn cleared(rules: &[Value], change: bool) -> (Result<()>, Vec<Value>) {
        let mut left = rules.to_vec();
        let result = clear_with(
            &mut |args| {
                if args == "-j rule show" {
                    return Ok(Value::from(left.clone()).to_string());
                }
                let pref = args
                    .strip_prefix("rule del pref ")
                    .and_then(|r| {
                        r.strip_suffix(
                            " iif lo ipproto tcp dport 443 uidrange 114-114 unreachable protocol 88",
                        )
                    })
                    .unwrap_or_else(|| panic!("unexpected `ip {args}`"));
                left.retain(|r| r["priority"] != pref.parse::<u32>().unwrap());
                Ok(String::new())
            },
            change,
        );
        (result, left)
    }

    #[test]
    fn no_rule_is_added_and_an_earlier_one_goes() {
        let local = json!({"priority": 0, "src": "all", "table": "local"});
        let main = json!({"priority": 32766, "src": "all", "table": "main"});
        let default = json!({"priority": 32767, "src": "all", "table": "default"});
        // Alike but for one part more or another value.
        let mut marked = rule(32300);
        marked["fwmark"] = json!("0x2");
        let mut other = rule(32301);
        other["protocol"] = json!("static");
        for (rules, ours) in [
            // A kernel at boot has no rule for the table `default` in IPv6.
            (vec![local.clone(), main.clone(), default], 32765),
            (vec![local.clone(), main], 32767),
            (
                vec![
                    local,
                    json!({"priority": 32000, "src": "all", "table": "main", "protocol": "static"}),
                    marked,
                    other,
                    json!({"priority": 32500, "src": "all", "table": "201"}),
                ],
                32001,
            ),
        ] {
            for change in [false, true] {
                let (result, left) = cleared(&rules, change);
                result.unwrap();
                assert_eq!(left, rules);
            }

            let mut with_ours = rules.clone();
            with_ours.push(rule(ours));
            let (result, left) = cleared(&with_ours, false);
            result.unwrap_err();
            assert_eq!(left, with_ours, "a check without --repair changes nothing");
            // Newer releases of `ip` list the mask of the port.
            with_ours.last_mut().unwrap()["dport_mask"] = json!("0xffff");
            let (result, left) = cleared(&with_ours, true);
            result.unwrap();
            assert_eq!(left, rules);
        }
    }

    #[test]
    fn a_rule_that_may_be_left_is_an_error() {
        let list = Value::from(vec![rule(32767)]).to_string();
        clear_with(
            &mut |args| {
                if args == "-j rule show" {
                    return Ok(list.clone());
                }
                bail!("RTNETLINK answers: No buffer space available")
            },
            true,
        )
        .unwrap_err();
        clear_with(
            &mut |_| bail!("RTNETLINK answers: No buffer space available"),
            true,
        )
        .unwrap_err();
        clear_with(&mut |_| bail!("RTNETLINK answers: Operation not supported"), true).unwrap();
    }
}
