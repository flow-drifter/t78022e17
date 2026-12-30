//! Falls back to the guard's basic rules after boots in a row without a LAN network.
//!
//! A fault in the guard can keep UniFi from setting its networks up, and then nobody can log in to
//! repair it. So each boot counts until a check has found a LAN network with an address. After
//! [`LIMIT`] boots in a row without one, the guard loads only its firewall chains, which block the
//! gateway's own traffic, and leaves the rest out: UniFi OS integration files other than the console
//! badge, and repairs of its rules in UniFi. [`load_config`] returns the configuration without the
//! files, and marks it for the rest. Only `provision-unifi` by hand still changes UniFi.
//!
//! It stays so until a reload or an install. A gateway where no LAN network was ever found, such as
//! one without any, isn't counted.
//!
//! [`load_config`]: crate::config::load_config

use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fs, io};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::check::run_ip;
use crate::config::{GuardConfig, Mode, iface_pattern_matches};
use crate::csp::atomic_write_bytes_0644;

const FILENAME: &str = "boots.json";
/// Boots in a row without a LAN network, before one that starts with the basic rules.
const LIMIT: u32 = 3;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Boots {
    /// The kernel's ID of the boot counted last.
    boot_id: String,
    /// Whether a LAN network was found since the last reload.
    lan_found: bool,
    /// Boots started since then, or since a LAN network was found last.
    without_lan: u32,
    /// Whether the guard loads its basic rules only.
    basic: bool,
}

impl Boots {
    fn started(&mut self, boot_id: &str) {
        if self.boot_id != boot_id {
            boot_id.clone_into(&mut self.boot_id);
            if self.lan_found {
                self.without_lan = self.without_lan.saturating_add(1);
                self.basic |= self.without_lan > LIMIT;
            }
        }
    }

    /// The full guard, with a new count. A LAN network found before still counts if `keep_lan`.
    fn reset(&mut self, boot_id: String, lan: bool, keep_lan: bool) {
        *self = Self {
            boot_id,
            lan_found: lan || (keep_lan && self.lan_found),
            ..Self::default()
        };
    }

    /// Counts the boot first, in case that wasn't saved: a fourth one must stay with the basic rules.
    fn found_lan(&mut self, boot_id: &str) {
        self.started(boot_id);
        self.lan_found = true;
        self.without_lan = 0;
    }
}

fn path(config_path: &Path) -> PathBuf {
    config_path.with_file_name(FILENAME)
}

fn read(config_path: &Path) -> Result<Boots> {
    let path = path(config_path);
    match read_again(|| fs::read(&path)) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).with_context(|| format!("cannot read {}", path.display()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Boots::default()),
        Err(err) => Err(err).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Runs `read` again, twice at most and after a moment, if it fails for another reason than that the
/// file is missing: one failed read must not end the count, or the basic rules.
fn read_again(read: impl Fn() -> io::Result<Vec<u8>>) -> io::Result<Vec<u8>> {
    for wait_ms in [50, 200] {
        match read() {
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                eprintln!("WARNING: cannot read the count of boots: {err}; trying again");
                std::thread::sleep(Duration::from_millis(wait_ms));
            }
            result => return result,
        }
    }
    read()
}

/// Changes the saved count, starting over if it can't be read. Boots then count as if a LAN network had
/// been found: a lost count must not end the protection while none comes up.
fn update(config_path: &Path, change: impl FnOnce(&mut Boots)) -> Result<()> {
    let before = read(config_path).inspect_err(|err| eprintln!("WARNING: {err:#}; counting boots anew"));
    let mut boots = before.as_ref().cloned().unwrap_or(Boots {
        lan_found: true,
        ..Boots::default()
    });
    change(&mut boots);
    if before.is_ok_and(|before| before == boots) {
        return Ok(());
    }
    atomic_write_bytes_0644(&path(config_path), &serde_json::to_vec(&boots)?)
}

pub fn boot_id() -> Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").context("cannot read the boot ID")?;
    Ok(id.trim().to_string())
}

/// Whether the guard loads its basic rules only. Counts the current boot even if that can't be saved,
/// as on a full disk.
pub fn basic(config_path: &Path) -> bool {
    let (Ok(mut boots), Ok(boot_id)) = (read(config_path), boot_id()) else {
        return false;
    };
    boots.started(&boot_id);
    boots.basic
}

/// Counts this boot, once.
pub fn count(config_path: &Path) -> Result<()> {
    let boot_id = boot_id()?;
    update(config_path, |boots| boots.started(&boot_id))
}

/// Ends the count if a LAN network has an address.
pub fn check(config_path: &Path, lan_interfaces: &[String]) -> Result<()> {
    if lan_has_address(lan_interfaces)? {
        let boot_id = boot_id()?;
        update(config_path, |boots| boots.found_lan(&boot_id))?;
    }
    Ok(())
}

/// Goes back to the full guard and starts to count anew. After an install (`keep_lan`) boots count
/// even if no LAN network has an address now: the new version may have the same fault. After a reload
/// they don't, which is how a gateway whose LAN networks were removed on purpose keeps the full guard.
pub fn reset(config_path: &Path, lan_interfaces: &[String], keep_lan: bool) -> Result<()> {
    let (boot_id, lan) = (boot_id()?, lan_has_address(lan_interfaces)?);
    update(config_path, |boots| boots.reset(boot_id, lan, keep_lan))
}

/// Removes the saved count.
pub fn remove(config_path: &Path) -> Result<()> {
    let path = path(config_path);
    match fs::remove_file(&path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            Err(err).with_context(|| format!("cannot remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

pub fn lan_has_address(lan_interfaces: &[String]) -> Result<bool> {
    let out = run_ip(&["-4", "-o", "addr", "show", "scope", "global"])?;
    Ok(has_address(&out, lan_interfaces))
}

/// Whether `ip -4 -o addr show` lists an address of an interface that `lan_interfaces` names.
fn has_address(out: &str, lan_interfaces: &[String]) -> bool {
    out.lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .any(|iface| lan_interfaces.iter().any(|lan| iface_pattern_matches(lan, iface)))
}

/// What [`message`] has no room for.
pub const PROVISION_HINT: &str = "if what the guard set up in UniFi is the cause, also set backstop.enabled \
     to false in egress.json before the reload, or the next check sets it up again";

/// What happened and what to do, for somebody who may have only SSH or the console. In two items, as
/// the edge cuts each after 200 bytes.
pub fn message(cfg: &GuardConfig) -> [String; 2] {
    let traffic = match cfg.mode {
        Mode::Enforce => "still blocked",
        Mode::Monitor => "only logged, as configured",
    };
    [
        format!(
            "Basic rules only, after {LIMIT} boots without a LAN network. The gateway's own traffic is {traffic}."
        ),
        "Next, over SSH: 1. `/data/picket-unifi-guard/picket-unifi-guard unprovision-unifi --restore-ntp` \
         2. `systemctl reload picket-unifi-guard`. Its files and its part in UniFi return with the next check."
            .to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_config;

    #[test]
    fn the_fourth_boot_in_a_row_without_a_lan_network_gets_the_basic_rules() {
        let mut boots = Boots {
            boot_id: "0".into(),
            lan_found: true,
            ..Boots::default()
        };
        for (id, basic) in [("1", false), ("2", false), ("3", false), ("4", true)] {
            // A retry or a restart of the service is no boot.
            for _ in 0..5 {
                boots.started(id);
                assert_eq!(boots.basic, basic, "boot {id}");
            }
        }
        // A good boot doesn't end it.
        boots.found_lan("4");
        boots.started("5");
        assert!(boots.basic);

        // Nor does one whose count couldn't be saved.
        let mut unsaved = Boots {
            boot_id: "3".into(),
            lan_found: true,
            without_lan: LIMIT,
            basic: false,
        };
        unsaved.found_lan("4");
        assert!(unsaved.basic);
    }

    #[test]
    fn a_boot_with_a_lan_network_starts_the_count_over() {
        let mut boots = Boots::default();
        boots.found_lan("0");
        for id in 1..20 {
            boots.started(&id.to_string());
            if id % 3 == 0 {
                boots.found_lan(&id.to_string());
            }
            assert!(!boots.basic, "boot {id}");
        }
    }

    #[test]
    fn a_gateway_that_never_had_a_lan_network_is_not_counted() {
        let mut boots = Boots::default();
        for id in 1..20 {
            boots.started(&id.to_string());
        }
        assert!(!boots.basic);
    }

    #[test]
    fn a_reset_gives_the_full_guard_and_an_install_keeps_counting() {
        for (lan, keep_lan, counts) in [(true, false, true), (false, false, false), (false, true, true)] {
            let mut boots = Boots {
                boot_id: "4".into(),
                lan_found: true,
                without_lan: 4,
                basic: true,
            };
            boots.reset("4".into(), lan, keep_lan);
            assert!(!boots.basic);
            for id in ["4", "5", "6", "7"] {
                boots.started(id);
                assert!(!boots.basic, "boot {id}");
            }
            boots.started("8");
            assert_eq!(boots.basic, counts, "lan {lan}, keep_lan {keep_lan}");
        }
    }

    #[test]
    fn a_lan_network_is_a_named_interface_with_an_address() {
        let lan = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
        let out = "\
4: eth4    inet 198.51.100.2/24 brd 198.51.100.255 scope global eth4\\       valid_lft forever
9: br20    inet 192.0.2.1/24 brd 192.0.2.255 scope global br20\\       valid_lft forever
";
        assert!(has_address(out, &lan(&["br+"])));
        assert!(has_address(out, &lan(&["lan0", "br20"])));
        assert!(!has_address(out, &lan(&["br0"])));
        assert!(!has_address(out.lines().next().unwrap(), &lan(&["br+"])));
        assert!(!has_address("", &lan(&["br+"])));
    }

    #[test]
    fn the_saved_count_decides_what_the_configuration_turns_on() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("egress.json");
        fs::write(&config, r#"{"mode": "enforce"}"#).unwrap();
        let full = load_config(&config).unwrap();
        assert!(!full.basic && full.bluetooth_block.enabled);

        update(&config, |boots| boots.basic = true).unwrap();
        // However the configuration changes meanwhile.
        for text in [
            r#"{"mode": "enforce"}"#,
            r#"{"mode": "enforce", "bluetooth_block": {"enabled": true}}"#,
        ] {
            fs::write(&config, text).unwrap();
            let cfg = load_config(&config).unwrap();
            assert!(cfg.basic);
            assert!(!cfg.bluetooth_block.enabled && !cfg.uidb_loopback.enabled && !cfg.console_csp.enabled);
            assert!(!cfg.log_filters.systemd && !cfg.log_filters.syslog_ng);
            // What blocks, and what says so.
            assert_eq!((cfg.mode, &cfg.unifi), (full.mode, &full.unifi));
            assert!(cfg.backstop.enabled && cfg.console_badge.enabled);
        }
        // The fourth boot has the basic rules even if the disk is full and its count isn't saved.
        update(&config, |boots| {
            *boots = Boots {
                boot_id: "an earlier boot".into(),
                lan_found: true,
                without_lan: LIMIT,
                basic: false,
            };
        })
        .unwrap();
        assert!(load_config(&config).unwrap().basic);

        // An access point has no networks of its own.
        fs::write(&config, include_str!("../egress.ap.example.json")).unwrap();
        assert!(!load_config(&config).unwrap().basic);

        // An unreadable count is the full guard, and is replaced.
        fs::write(&config, r#"{"mode": "enforce"}"#).unwrap();
        fs::write(path(&config), "{").unwrap();
        assert!(!load_config(&config).unwrap().basic);
        count(&config).unwrap();
        let anew = read(&config).unwrap();
        assert_eq!(anew.boot_id, boot_id().unwrap());
        assert!(anew.lan_found, "the next boots count");

        remove(&config).unwrap();
        remove(&config).unwrap();
        assert_eq!(read(&config).unwrap(), Boots::default());
    }

    #[test]
    fn a_failed_read_is_tried_again() {
        let run = |results: Vec<io::Result<Vec<u8>>>| {
            let left = std::cell::RefCell::new(results.into_iter());
            let result = read_again(|| left.borrow_mut().next().unwrap());
            (result.map_err(|err| err.kind()), left.into_inner().count())
        };
        let fails = || Err(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(run(vec![fails(), fails(), Ok(vec![7])]), (Ok(vec![7]), 0));
        let denied = Err(io::ErrorKind::PermissionDenied);
        assert_eq!(run(vec![fails(), fails(), fails(), Ok(vec![7])]), (denied, 1));
        let missing = Err(io::ErrorKind::NotFound.into());
        assert_eq!(run(vec![missing, Ok(vec![7])]), (Err(io::ErrorKind::NotFound), 1));
    }

    #[test]
    fn the_message_fits_into_the_edges_report() {
        for (mode, traffic) in [("enforce", "still blocked"), ("monitor", "only logged")] {
            let cfg = crate::config::parse_config_str(&format!(r#"{{"mode": "{mode}"}}"#)).unwrap();
            let [what, next] = message(&cfg);
            assert!(what.contains(traffic), "{what}");
            for text in [what, next] {
                assert!(
                    text.len() <= crate::check::MAX_ITEM_BYTES,
                    "{} bytes: {text}",
                    text.len()
                );
            }
        }
    }
}
