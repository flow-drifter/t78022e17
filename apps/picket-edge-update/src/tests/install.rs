//! `picket-edge-update install` (edge-unifi.md §2, §1; edge.md §14 Lock).

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use super::{mode, mutating};
use crate::accounts::{PICKET_GID, PICKET_UID, SYSUSERS_CONF};
use crate::system::System;
use crate::testing::{World, min_unifi_os, mkdir_mode};
use crate::units::{
    ACCOUNTS, EDGE, HELPER, NAMES_PATH, NAMES_SERVICE, TIMESYNC_PATH, TIMESYNC_SERVICE, UPDATE_PATH,
    UPDATE_SERVICE,
};

fn ssd_world() -> World {
    let w = World::new();
    w.write_edge_json(Some("/volume1/.picket"));
    w
}

#[test]
fn fresh_unifi_install_every_step() {
    let w = ssd_world();
    let rep = w.install("1.4.0", false).unwrap();
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);

    // The same service group can run both a fresh install and a streamed release.
    assert_eq!(mode(&w.real("/data/picket/bin/1.4.0")), 0o755);
    assert_eq!(w.sys.owner_of("/data/picket/bin/1.4.0"), (0, PICKET_GID));
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    for b in crate::release::BINARIES {
        let p = w.real(format!("/data/picket/bin/1.4.0/{b}"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("#!{b} 1.4.0\n"));
        assert_eq!(mode(&p), 0o755);
        assert_eq!(
            w.sys.owner_of(&format!("/data/picket/bin/1.4.0/{b}")),
            (0, PICKET_GID)
        );
    }
    assert_eq!(mode(&w.real("/data/picket/bin")), 0o755);
    assert_eq!(mode(&w.real("/data/picket/bin/.lock")), 0o600);

    // Accounts.
    assert_eq!(
        std::fs::read_to_string(w.real("/data/picket/etc/sysusers.conf")).unwrap(),
        SYSUSERS_CONF
    );
    assert!(w.sys.calls().contains(&"systemd-sysusers".to_string()));
    crate::accounts::verify(&w.root).unwrap();

    // Step 4: directories, owners, modes.
    assert_eq!(w.sys.owner_of("/data/picket/etc"), (0, 880));
    assert_eq!(mode(&w.real("/data/picket/etc")), 0o750);
    assert_eq!(w.sys.owner_of("/data/picket/etc/edge.json"), (0, 880));
    assert_eq!(mode(&w.real("/data/picket/etc/edge.json")), 0o640);
    assert_eq!(w.sys.owner_of("/data/picket/var"), (880, 880));
    assert_eq!(mode(&w.real("/data/picket/var")), 0o750);
    assert_eq!(w.sys.owner_of("/data/picket/helper"), (881, 881));
    assert_eq!(mode(&w.real("/data/picket/helper")), 0o700);
    for d in [
        "/volume1/.picket",
        "/volume1/.picket/bundles",
        "/volume1/.picket/spool",
        "/volume1/.picket/verdicts",
    ] {
        assert_eq!(w.sys.owner_of(d), (880, 880), "{d}");
        assert_eq!(mode(&w.real(d)), 0o750, "{d}");
    }
    let marker = std::fs::read_to_string(w.real("/volume1/.picket/.picket-ssd")).unwrap();
    let id = std::fs::read_to_string(w.real("/data/picket/var/ssd-id")).unwrap();
    assert_eq!(marker, id);
    assert_eq!(marker.trim().len(), 32);
    assert_eq!(w.sys.owner_of("/volume1/.picket/.picket-ssd"), (880, 880));
    assert_eq!(w.sys.owner_of("/data/picket/var/ssd-id"), (880, 880));
    assert_eq!(mode(&w.real("/volume1/.picket/.picket-ssd")), 0o640);
    assert_eq!(mode(&w.real("/data/picket/var/ssd-id")), 0o640);

    // Step 5: units as files, the same text `units` prints.
    for (name, text) in w.units() {
        let p = w.real(format!("/etc/systemd/system/{name}"));
        assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_file());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), text);
        assert_eq!(mode(&p), 0o644);
    }
    assert!(w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-/volume1\n"));
    for u in [HELPER, EDGE, UPDATE_PATH, TIMESYNC_PATH, NAMES_PATH] {
        assert_eq!(
            w.sys.links(u).into_iter().collect::<Vec<_>>(),
            [format!("multi-user.target.wants/{u}")]
        );
    }
    assert!(w.sys.links(ACCOUNTS).is_empty());
    assert!(w.sys.links(UPDATE_SERVICE).is_empty());
    assert!(w.sys.links(TIMESYNC_SERVICE).is_empty());
    assert!(w.sys.links(NAMES_SERVICE).is_empty());

    // Step 6: reload, enable, then start the helper, the edge, the path units. The clock sync
    // oneshot only runs when its path unit starts it.
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl daemon-reload",
            "systemctl enable picket-edge-helper.service",
            "systemctl enable picket-edge-names.path",
            "systemctl enable picket-edge-timesync.path",
            "systemctl enable picket-edge-update.path",
            "systemctl enable picket-edge.service",
            "systemctl start picket-edge-helper.service",
            "systemctl start picket-edge.service",
            "systemctl start picket-edge-update.path",
            "systemctl start picket-edge-names.path",
            "systemctl start picket-edge-timesync.path",
        ]
    );
    assert_eq!(
        w.sys.state(ACCOUNTS),
        "active",
        "pulled in by the helper and edge"
    );
    assert_eq!(w.sys.state(UPDATE_SERVICE), "inactive");
    assert_eq!(w.sys.state(NAMES_SERVICE), "inactive");
    w.assert_own_service_untouched();
}

#[test]
fn second_run_changes_and_restarts_nothing() {
    let w = ssd_world();
    w.install("1.4.0", false).unwrap();
    w.sys.clear_calls();
    let rep = w.install("1.4.0", false).unwrap();
    assert!(rep.actions.is_empty(), "{:?}", rep.actions);
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
    assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());
    assert!(!w.sys.calls().contains(&"systemd-sysusers".to_string()));
}

#[test]
fn rerun_from_bin_current_is_a_no_op() {
    // `/data/picket/bin/current/picket-edge-update install`: the source is bin/<version>/.
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    w.sys.clear_calls();
    let rep = crate::install::install(
        &w.root,
        &w.sys,
        &crate::install::InstallOptions {
            force: false,
            src_dir: Path::new("/data/picket/bin/1.4.0").to_path_buf(),
            version: "1.4.0".into(),
        },
    )
    .unwrap();
    assert!(rep.actions.is_empty(), "{:?}", rep.actions);
    assert!(mutating(&w.sys.calls()).is_empty());
}

#[test]
fn repair_rewrites_deleted_and_edited_units() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    let edge = w.unit_text(EDGE).unwrap();
    std::fs::remove_file(w.real("/etc/systemd/system/picket-edge-update.path")).unwrap();
    w.write_unit(EDGE, &format!("{edge}# local edit\n"));
    w.sys.clear_calls();
    let rep = w.install("1.4.0", false).unwrap();
    assert_eq!(w.unit_text(EDGE).unwrap(), edge);
    assert!(w.unit_text(UPDATE_PATH).is_some());
    assert!(
        rep.actions
            .iter()
            .any(|a| a.contains("wrote /etc/systemd/system/picket-edge.service"))
    );
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl daemon-reload",
            "systemctl enable picket-edge-update.path",
            "systemctl reenable picket-edge.service",
            "systemctl restart picket-edge.service",
            "systemctl restart picket-edge-update.path",
        ]
    );
    w.assert_own_service_untouched();
}

/// A unit replaced by a symlink becomes a file again (units are files, so systemd loads them
/// before `/data` is mounted), and a corrupted binary is rewritten and its unit restarted
/// (edge-unifi.md §2 steps 2, 5 and 6).
#[test]
fn repair_replaces_a_symlinked_unit_and_a_corrupted_binary() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    let accounts = w.unit_text(ACCOUNTS).unwrap();
    std::fs::write(w.real("/acc.service"), &accounts).unwrap();
    std::fs::remove_file(w.real("/etc/systemd/system/picket-edge-accounts.service")).unwrap();
    std::os::unix::fs::symlink(
        w.real("/acc.service"),
        w.real("/etc/systemd/system/picket-edge-accounts.service"),
    )
    .unwrap();
    std::fs::write(w.real("/data/picket/bin/1.4.0/picket-edge-helper"), "corrupt").unwrap();
    w.sys.clear_calls();
    w.install("1.4.0", false).unwrap();
    let p = w.real("/etc/systemd/system/picket-edge-accounts.service");
    assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_file());
    assert_eq!(std::fs::read_to_string(&p).unwrap(), accounts);
    assert_eq!(
        std::fs::read_to_string(w.real("/data/picket/bin/1.4.0/picket-edge-helper")).unwrap(),
        "#!picket-edge-helper 1.4.0\n"
    );
    let calls = mutating(&w.sys.calls());
    assert!(
        calls.contains(&"systemctl daemon-reload".to_string()),
        "{calls:?}"
    );
    assert!(
        calls.contains(&"systemctl restart picket-edge-helper.service".to_string()),
        "a changed binary: {calls:?}"
    );
    assert!(
        !calls.contains(&"systemctl restart picket-edge.service".to_string()),
        "{calls:?}"
    );
    w.assert_own_service_untouched();
}

/// `bin/.lock` is `root:root` 0600, whatever it was (edge.md §14, Lock).
#[test]
fn the_lock_file_is_repaired_to_root_only() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    let lock = w.real("/data/picket/bin/.lock");
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o666)).unwrap();
    w.sys.set_owner("/data/picket/bin/.lock", 880, 880);
    w.install("1.4.0", false).unwrap();
    assert_eq!(mode(&lock), 0o600);
    assert_eq!(w.sys.owner_of("/data/picket/bin/.lock"), (0, 0));
}

#[test]
fn changed_install_section_leaves_no_stale_link() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    let edge = w.unit_text(EDGE).unwrap();
    // An older version's [Install] section, enabled.
    w.write_unit(
        EDGE,
        &edge.replace("WantedBy=multi-user.target", "WantedBy=network-online.target"),
    );
    w.sys.systemctl(&["reenable", EDGE]).unwrap();
    assert_eq!(
        w.sys.links(EDGE).into_iter().collect::<Vec<_>>(),
        ["network-online.target.wants/picket-edge.service"]
    );
    w.install("1.4.0", false).unwrap();
    assert_eq!(
        w.sys.links(EDGE).into_iter().collect::<Vec<_>>(),
        ["multi-user.target.wants/picket-edge.service"]
    );
}

#[test]
fn upgrade_restarts_only_what_changed_and_keeps_two_versions() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    w.sys.clear_calls();
    w.install("1.5.0", false).unwrap();
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service"
        ]
    );
    w.install("1.6.0", false).unwrap();
    assert_eq!(w.version_dirs(), ["1.5.0", "1.6.0"]);
    w.assert_own_service_untouched();
}

#[test]
fn newer_current_refused_unless_forced() {
    let w = World::new();
    w.install("1.6.0", false).unwrap();
    w.sys.clear_calls();
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(e.contains("newer") && e.contains("--force"), "{e}");
    assert_eq!(w.current().as_deref(), Some("1.6.0"));
    assert!(mutating(&w.sys.calls()).is_empty());
    assert_eq!(w.version_dirs(), ["1.6.0"]);
    w.install("1.4.0", true).unwrap();
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(w.version_dirs(), ["1.4.0", "1.6.0"]);
    assert!(mutating(&w.sys.calls()).contains(&"systemctl restart picket-edge.service".to_string()));
}

#[test]
fn root_and_systemd_checks_apply_even_with_force() {
    let w = World::new();
    w.sys.st.borrow_mut().is_root = false;
    assert!(w.install("1.4.0", true).unwrap_err().to_string().contains("root"));
    w.sys.st.borrow_mut().is_root = true;
    w.sys.st.borrow_mut().booted = false;
    assert!(
        w.install("1.4.0", true)
            .unwrap_err()
            .to_string()
            .contains("systemd")
    );
    assert!(!w.exists("/data/picket/bin"));
}

#[test]
fn lock_held_by_an_update_then_its_holder_dies() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    let holder = std::fs::File::open(w.real("/data/picket/bin/.lock")).unwrap();
    holder.lock().unwrap();
    // Something to repair, which a waiting install must leave alone.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(w.real("/data/picket/bin"), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    w.sys.set_owner("/data/picket", 0, 880);
    w.sys.clear_calls();
    let before = w.sys.st.borrow().clock;
    let e = w.install("1.5.0", false).unwrap_err().to_string();
    assert!(
        e.contains("an update holds") && e.contains("nothing was changed"),
        "{e}"
    );
    assert!(w.sys.st.borrow().clock - before >= crate::lock::LOCK_WAIT);
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert!(mutating(&w.sys.calls()).is_empty());
    assert!(
        !w.sys.calls().iter().any(|c| c.starts_with("chown")),
        "{:?}",
        w.sys.calls()
    );
    assert_eq!(mode(&w.real("/data/picket/bin")), 0o700);
    assert_eq!(w.version_dirs(), ["1.4.0"]);
    // The holder is killed: the kernel releases the lock.
    drop(holder);
    let rep = w.install("1.5.0", false).unwrap();
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert_eq!(mode(&w.real("/data/picket/bin")), 0o755);
    assert_eq!(w.sys.owner_of("/data/picket"), (0, 0));
    assert!(
        rep.actions.iter().any(|a| a == "chmod 755 /data/picket/bin"),
        "{:?}",
        rep.actions
    );
}

#[test]
fn retires_unlisted_units_but_not_core_or_masks_and_deletes_a_leftover_snapshot() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    w.write_unit(
        "picket-edge-old.timer",
        "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n",
    );
    w.sys.systemctl(&["enable", "picket-edge-old.timer"]).unwrap();
    w.sys.set_active("picket-edge-old.timer", "active");
    w.write_unit(
        "picket-core.service",
        "[Service]\nExecStart=/usr/bin/picket-core\n",
    );
    w.write_unit(
        "picket-unifi-guard.service",
        "[Service]\nExecStart=/data/picket-unifi-guard/picket-unifi-guard apply\n",
    );
    w.write_unit(
        "picket-unifi-guard-check.service",
        "[Service]\nExecStart=/data/picket-unifi-guard/picket-unifi-guard check --repair\n",
    );
    w.write_unit(
        "picket-unifi-guard-check.timer",
        "[Timer]\nOnUnitActiveSec=10min\n",
    );
    w.sys
        .systemctl(&["enable", "picket-unifi-guard.service"])
        .unwrap();
    w.sys.set_active("picket-unifi-guard.service", "active");
    w.sys
        .systemctl(&["enable", "picket-unifi-guard-check.timer"])
        .unwrap();
    w.sys.set_active("picket-unifi-guard-check.timer", "active");
    w.write_unit(
        "picket-relay.service",
        "[Service]\nExecStart=/usr/bin/picket-relay\n[Install]\nWantedBy=multi-user.target\n",
    );
    w.sys.systemctl(&["enable", "picket-relay.service"]).unwrap();
    w.sys.set_active("picket-relay.service", "active");
    w.write_unit("picket-accounts.service", "[Service]\nExecStart=/usr/bin/true\n");
    std::os::unix::fs::symlink(
        "/dev/null",
        w.real("/etc/systemd/system/picket-edge-gone.service"),
    )
    .unwrap();
    mkdir_mode(&w.root, "/data/picket/bin/.units-prev/units", 0o755);
    mkdir_mode(&w.root, "/data/picket/bin/.units-prev.tmp", 0o755);
    w.sys.clear_calls();
    w.install("1.4.0", false).unwrap();
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl disable --now picket-edge-old.timer",
            "systemctl daemon-reload",
            // The edge may be on the trial the snapshot belonged to.
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service"
        ]
    );
    assert!(!w.exists("/etc/systemd/system/picket-edge-old.timer"));
    assert!(w.exists("/etc/systemd/system/picket-core.service"));
    assert!(w.exists("/etc/systemd/system/picket-unifi-guard.service"));
    assert!(w.exists("/etc/systemd/system/picket-unifi-guard-check.service"));
    assert!(w.exists("/etc/systemd/system/picket-unifi-guard-check.timer"));
    assert!(w.exists("/etc/systemd/system/picket-relay.service"));
    assert_eq!(w.sys.state("picket-relay.service"), "active");
    assert!(w.exists("/etc/systemd/system/picket-accounts.service"));
    assert!(w.exists("/etc/systemd/system/picket-edge-gone.service"));
    assert!(!w.snapshot_exists());
    assert!(!w.exists("/data/picket/bin/.units-prev.tmp"));
}

#[test]
fn masked_unit_is_left_alone() {
    let w = World::new();
    std::os::unix::fs::symlink("/dev/null", w.real("/etc/systemd/system/picket-edge-update.path")).unwrap();
    let rep = w.install("1.4.0", false).unwrap();
    assert!(
        rep.warnings
            .iter()
            .any(|x| x.contains("picket-edge-update.path is masked")),
        "{:?}",
        rep.warnings
    );
    assert_eq!(
        std::fs::read_link(w.real("/etc/systemd/system/picket-edge-update.path")).unwrap(),
        Path::new("/dev/null")
    );
    assert!(
        !w.sys.calls().iter().any(|c| c.starts_with("systemctl ")
            && !c.starts_with("systemctl is-")
            && c.ends_with(UPDATE_PATH))
    );
}

#[test]
fn accounts_with_other_ids_are_refused() {
    let w = World::new();
    w.sys.st.borrow_mut().sysusers_conflict = true;
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(e.contains("user picket is 1234:880"), "{e}");
    assert!(w.unit_text(EDGE).is_none());
    assert!(!w.exists("/data/picket/var"));
}

#[test]
fn model_and_firmware_warnings_carry_on() {
    let w = World::new();
    w.sys.st.borrow_mut().model = Some("UniFi Dream Machine Pro".into());
    std::fs::write(w.real("/usr/lib/version"), "UCGF.ipq9574.v1.0.0.abc.1\n").unwrap();
    let rep = w.install("1.4.0", false).unwrap();
    assert_eq!(rep.warnings.len(), 2, "{:?}", rep.warnings);
    assert!(rep.warnings[0].contains("UniFi Dream Machine Pro"));
    assert!(rep.warnings[1].contains(&format!("below the minimum {}", min_unifi_os())));
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
}

/// `data_dir` and `ssd_dir` belong to the edge: one that overlaps a root-owned path would hand
/// the edge `bin/`, the config or helper directory or the units, so `install` refuses it
/// before changing anything (edge.md §2, edge-unifi.md §2 step 4).
#[test]
fn data_dir_or_ssd_dir_overlapping_root_owned_paths_is_refused() {
    for (data_dir, ssd_dir) in [
        ("/data/picket/helper", None),
        ("/data/picket/bin/var", None),
        ("/data/picket/etc", None),
        ("/data", None),
        ("/etc/systemd/system/picket", None),
        ("/data/picket/var", Some("/data/picket/bin")),
        ("/volume1/.picket/var", Some("/volume1/.picket")),
        ("/data/picket/var", Some("/data/picket/var/ssd")),
    ] {
        let w = World::new();
        let ssd = ssd_dir
            .map(|s| format!("\"{s}\""))
            .unwrap_or_else(|| "null".into());
        std::fs::write(
            w.real("/data/picket/etc/edge.json"),
            format!(
                "{{\"data_dir\": \"{data_dir}\", \"ssd_dir\": {ssd}, \"release_keys\": [\"{}\"]}}",
                w.keys.pub_b64
            ),
        )
        .unwrap();
        let e = w.install("1.4.0", false).unwrap_err().to_string();
        assert!(
            e.contains("overlaps") || e.contains("contains"),
            "{data_dir} {ssd_dir:?}: {e}"
        );
        assert!(!w.exists("/data/picket/bin"), "{data_dir}: nothing changed");
        assert!(!w.exists("/data/picket/helper"), "{data_dir}");
        assert!(w.unit_text(EDGE).is_none());
    }
}

/// Issue #601: a directory `install` creates and gives to the edge must sit under directories
/// only root can change. Under one the edge (or anyone else) owns, or one writable by others, a
/// link swapped into the path would send the new directory and its owner anywhere: the unit
/// directory, say. Such a `data_dir` is refused, and nothing is created through the link.
#[test]
fn a_data_dir_under_a_directory_another_user_can_change_is_refused() {
    for loose in ["owned", "writable"] {
        let w = World::new();
        mkdir_mode(&w.root, "/srv/edge", 0o755);
        if loose == "owned" {
            w.sys.set_owner("/srv/edge", 880, 880);
        } else {
            std::fs::set_permissions(
                w.real("/srv/edge"),
                std::os::unix::fs::PermissionsExt::from_mode(0o777),
            )
            .unwrap();
        }
        mkdir_mode(&w.root, "/etc/systemd/system", 0o755);
        std::os::unix::fs::symlink(w.real("/etc/systemd/system"), w.real("/srv/edge/link")).unwrap();
        std::fs::write(
            w.real("/data/picket/etc/edge.json"),
            format!(
                "{{\"data_dir\": \"/srv/edge/link/picket.service.d\", \"release_keys\": [\"{}\"]}}",
                w.keys.pub_b64
            ),
        )
        .unwrap();
        let e = w.install("1.4.0", false).unwrap_err().to_string();
        assert!(
            e.contains("/srv/edge can be changed by a user other than root"),
            "{loose}: {e}"
        );
        assert!(
            !w.exists("/etc/systemd/system/picket.service.d"),
            "{loose}: nothing created through the link"
        );
        assert!(
            std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err(),
            "{loose}: refused before a release is selected"
        );
    }
}

/// Missing parents of a custom `data_dir` are created 0755 whatever the umask, so the next run,
/// which refuses a directory group or others can write, accepts them.
#[test]
fn a_data_dirs_missing_parents_are_created_0755_and_accepted_again() {
    let w = World::new();
    std::fs::write(
        w.real("/data/picket/etc/edge.json"),
        format!(
            "{{\"data_dir\": \"/srv/new/deep/picket\", \"release_keys\": [\"{}\"]}}",
            w.keys.pub_b64
        ),
    )
    .unwrap();
    w.install("1.4.0", false).unwrap();
    for dir in ["/srv/new", "/srv/new/deep"] {
        assert_eq!(mode(&w.real(dir)), 0o755, "{dir}");
    }
    w.install("1.4.0", false).unwrap();
}

/// Stock UniFi OS ships `/etc` and `/etc/systemd` as `0775 root:root` with `/etc/systemd/system`
/// `0755 root:root`. Install accepts that fixed unit-directory hierarchy while keeping symlinks,
/// world-writable ancestors, non-root groups/owners, a group-writable unit directory, and loose
/// configurable `data_dir` parents refused before `bin/current` is switched.
#[test]
fn unit_dir_accepts_stock_root_group_parents_without_weakening_other_checks() {
    let set_mode = |w: &World, logical: &str, m: u32| {
        std::fs::set_permissions(w.real(logical), std::fs::Permissions::from_mode(m)).unwrap();
    };

    // Stock UniFi OS permissions: /etc and /etc/systemd are 0775 root:root, system is 0755.
    let w = World::new();
    set_mode(&w, "/etc", 0o775);
    set_mode(&w, "/etc/systemd", 0o775);
    set_mode(&w, "/etc/systemd/system", 0o755);
    let rep = w.install("1.4.0", false).unwrap();
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert!(w.unit_text(EDGE).is_some());

    // Non-root group on a 0775 ancestor is refused.
    let w = World::new();
    set_mode(&w, "/etc/systemd", 0o775);
    w.sys.set_owner("/etc/systemd", 0, PICKET_GID);
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(e.contains("/etc/systemd"), "{e}");
    assert!(std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err());

    // World-writable /etc is refused even when owned by root:root.
    let w = World::new();
    set_mode(&w, "/etc", 0o777);
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(e.contains("/etc"), "{e}");
    assert!(std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err());

    // Non-root owner on /etc is refused.
    let w = World::new();
    w.sys.set_owner("/etc", PICKET_UID, 0);
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(e.contains("/etc"), "{e}");
    assert!(std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err());

    // `/` and `/etc/systemd/system` must remain strictly root-only (0775 root:root is refused).
    for strict in ["/", "/etc/systemd/system"] {
        let w = World::new();
        set_mode(&w, strict, 0o775);
        let e = w.install("1.4.0", false).unwrap_err().to_string();
        assert!(e.contains(strict), "{strict}: {e}");
        assert!(std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err());
    }

    // Symlink at any component of /etc/systemd/system is refused.
    for link_path in ["/etc", "/etc/systemd", "/etc/systemd/system"] {
        let w = World::new();
        let moved = w.real("/real-target");
        std::fs::rename(w.real(link_path), &moved).unwrap();
        std::os::unix::fs::symlink(&moved, w.real(link_path)).unwrap();
        let e = w.install("1.4.0", false).unwrap_err().to_string();
        assert!(e.contains(link_path) && e.contains("link"), "{link_path}: {e}");
        assert!(std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err());
    }

    // Configurable data_dir parents remain strictly checked (0775 root:root is still refused).
    let w = World::new();
    crate::testing::mkdir_mode(&w.root, "/srv/group-writable", 0o755);
    set_mode(&w, "/srv/group-writable", 0o775);
    set_data_dir(&w, "/srv/group-writable/picket");
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(
        e.contains("/srv/group-writable can be changed by a user other than root"),
        "{e}"
    );
    assert!(std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err());
}

/// Writes an `edge.json` naming `data_dir`.
fn set_data_dir(w: &World, data_dir: &str) {
    std::fs::write(
        w.real("/data/picket/etc/edge.json"),
        format!(
            "{{\"data_dir\": \"{data_dir}\", \"release_keys\": [\"{}\"]}}",
            w.keys.pub_b64
        ),
    )
    .unwrap();
}

/// A root-owned link that leads through a directory another user can change is refused, even
/// when the chain ends in a directory only root can change: that user could aim the link it
/// controls anywhere, systemd's unit directory included.
#[test]
fn a_data_dir_through_a_link_into_a_directory_another_user_can_change_is_refused() {
    let w = World::new();
    crate::testing::mkdir_mode(&w.root, "/home/picket", 0o755);
    w.sys.set_owner("/home/picket", 880, 880);
    std::os::unix::fs::symlink("/etc/systemd/system", w.real("/home/picket/anchor")).unwrap();
    crate::testing::mkdir_mode(&w.root, "/srv", 0o755);
    std::os::unix::fs::symlink("/home/picket/anchor", w.real("/srv/state-link")).unwrap();
    set_data_dir(&w, "/srv/state-link/picket.service.d");
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(
        e.contains("/home/picket can be changed by a user other than root"),
        "{e}"
    );
    assert!(
        !w.exists("/etc/systemd/system/picket.service.d"),
        "nothing created through the link"
    );
    assert!(
        std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err(),
        "refused before a release is selected"
    );
}

/// A `data_dir` behind links only root can change installs, and its missing parents, wherever
/// the links lead, are created there.
#[test]
fn a_data_dir_behind_root_only_links_installs_with_missing_parents() {
    let w = World::new();
    crate::testing::mkdir_mode(&w.root, "/vol/a", 0o755);
    std::os::unix::fs::symlink("vol/a", w.real("/state-link")).unwrap();
    std::os::unix::fs::symlink("/state-link", w.real("/via-link")).unwrap();
    set_data_dir(&w, "/via-link/new/deep/var");
    w.install("1.4.0", false).unwrap();
    for dir in ["/vol/a/new", "/vol/a/new/deep"] {
        assert_eq!(mode(&w.real(dir)), 0o755, "{dir}");
    }
    assert!(w.exists("/vol/a/new/deep/var"));
    w.install("1.4.0", false).unwrap();
}

/// A link loop on the way to `data_dir` fails with an error, before a release is selected.
#[test]
fn a_data_dir_behind_a_link_loop_is_refused() {
    let w = World::new();
    std::os::unix::fs::symlink("/loop-b", w.real("/loop-a")).unwrap();
    std::os::unix::fs::symlink("/loop-a", w.real("/loop-b")).unwrap();
    set_data_dir(&w, "/loop-a/picket");
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(
        e.contains("/loop-a is not a directory, or is too many links or levels deep"),
        "{e}"
    );
    assert!(std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err());
}

/// Missing parents too deep for the next run's walk are refused before any is created.
#[test]
fn a_data_dir_too_many_levels_deep_is_refused_before_creating_anything() {
    let w = World::new();
    crate::testing::mkdir_mode(&w.root, "/srv", 0o755);
    set_data_dir(&w, &format!("/srv/{}var", "a/".repeat(64)));
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(e.contains("too many links or levels deep"), "{e}");
    assert!(!w.exists("/srv/a"));
    assert!(std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err());
}

/// A missing directory whose name, from a link's target, isn't UTF-8 is refused rather than
/// created under another name.
#[test]
fn a_data_dir_through_a_link_to_a_non_utf8_name_is_refused() {
    use std::os::unix::ffi::OsStrExt;
    let w = World::new();
    crate::testing::mkdir_mode(&w.root, "/vol", 0o755);
    std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(b"vol/\xff"), w.real("/state-link")).unwrap();
    set_data_dir(&w, "/state-link/new/var");
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(e.contains("isn't UTF-8"), "{e}");
    assert!(
        std::fs::read_dir(w.real("/vol")).unwrap().next().is_none(),
        "nothing created"
    );
    assert!(std::fs::symlink_metadata(w.real("/data/picket/bin/current")).is_err());
}

/// An install cut short after creating `data_dir` and before giving it its owner and mode
/// leaves it unfinished (root, 1700), and the re-run finishes it rather than keeping it (#625).
#[test]
fn a_data_dir_left_unfinished_is_finished_by_the_rerun() {
    let w = World::new();
    let data = "/data/picket/var";
    w.sys.st.borrow_mut().fail_chown.insert(data.into());
    w.install("1.4.0", false).unwrap_err();
    assert_eq!(mode(&w.real(data)), 0o1700);
    assert_eq!(w.sys.owner_of(data), (0, 0));
    w.sys.st.borrow_mut().fail_chown.clear();
    w.install("1.4.0", false).unwrap();
    assert_eq!(mode(&w.real(data)), 0o750);
    assert_eq!(w.sys.owner_of(data), (PICKET_UID, PICKET_GID));

    // Cut short after the chown, before the mode: picket's, still 1700.
    let w = World::new();
    std::fs::create_dir(w.real(data)).unwrap();
    std::fs::set_permissions(w.real(data), std::fs::Permissions::from_mode(0o1700)).unwrap();
    w.sys.set_owner(data, PICKET_UID, PICKET_GID);
    w.install("1.4.0", false).unwrap();
    assert_eq!(mode(&w.real(data)), 0o750);
}

/// A finished directory the run didn't create keeps its mode, and neither a 1700 one someone
/// else owns nor a 1700 one with something in it is taken for an unfinished one.
#[test]
fn an_existing_data_dir_keeps_its_mode_and_owner() {
    use std::os::unix::ffi::OsStrExt;
    let utf8: &[u8] = b"kept";
    let not_utf8: &[u8] = b"kept\xff";
    for (uid, m, file) in [
        (0, 0o700, None),
        (1000, 0o1700, None),
        (0, 0o1700, Some(utf8)),
        (0, 0o1700, Some(not_utf8)),
    ] {
        let w = World::new();
        let data = "/data/picket/var";
        std::fs::create_dir(w.real(data)).unwrap();
        if let Some(name) = file {
            let name = std::ffi::OsStr::from_bytes(name);
            std::fs::write(w.real(data).join(name), "").unwrap();
        }
        std::fs::set_permissions(w.real(data), std::fs::Permissions::from_mode(m)).unwrap();
        w.sys.set_owner(data, uid, uid);
        let rep = w.install("1.4.0", false).unwrap();
        assert_eq!(mode(&w.real(data)), m, "{uid}");
        assert_eq!(w.sys.owner_of(data), (uid, uid));
        // The edge can't start with it: say so, and what to do.
        assert!(
            rep.warnings.iter().any(|x| {
                x.contains(&format!("{data} is owned by uid {uid}"))
                    && x.contains(&format!("chown -R picket:picket {data}"))
            }),
            "{:?}",
            rep.warnings
        );
    }

    // The same for a parent on the way to a custom `data_dir`.
    let w = World::new();
    crate::testing::mkdir_mode(&w.root, "/srv/private", 0o755);
    std::fs::write(
        w.real("/srv/private").join(std::ffi::OsStr::from_bytes(not_utf8)),
        "",
    )
    .unwrap();
    std::fs::set_permissions(w.real("/srv/private"), std::fs::Permissions::from_mode(0o1700)).unwrap();
    set_data_dir(&w, "/srv/private/new/picket");
    w.install("1.4.0", false).unwrap();
    assert_eq!(mode(&w.real("/srv/private")), 0o1700);
}

/// The same for a missing parent of a custom `data_dir` that the cut-short run created.
#[test]
fn a_data_dir_parent_left_unfinished_is_finished_by_the_rerun() {
    let w = World::new();
    set_data_dir(&w, "/srv/new/deep/picket");
    w.sys.st.borrow_mut().fail_chown.insert("/srv/new/deep".into());
    w.install("1.4.0", false).unwrap_err();
    assert_eq!(mode(&w.real("/srv/new/deep")), 0o1700);
    w.sys.st.borrow_mut().fail_chown.clear();
    w.install("1.4.0", false).unwrap();
    for dir in ["/srv/new", "/srv/new/deep"] {
        assert_eq!(mode(&w.real(dir)), 0o755, "{dir}");
    }
    assert_eq!(mode(&w.real("/srv/new/deep/picket")), 0o750);

    // Under a setgid parent the new directory inherits the bit (3700); it is still finished.
    let w = World::new();
    mkdir_mode(&w.root, "/srv", 0o755);
    std::fs::set_permissions(w.real("/srv"), std::fs::Permissions::from_mode(0o2755)).unwrap();
    set_data_dir(&w, "/srv/new/picket");
    w.sys.st.borrow_mut().fail_chown.insert("/srv/new".into());
    w.install("1.4.0", false).unwrap_err();
    assert_eq!(mode(&w.real("/srv/new")), 0o3700);
    w.sys.st.borrow_mut().fail_chown.clear();
    w.install("1.4.0", false).unwrap();
    assert_eq!(mode(&w.real("/srv/new")), 0o755);
}

/// A re-run repairs `bin/current` when it points anywhere but `bin/<version>`, even at a
/// directory of the same name elsewhere (edge-unifi.md §2).
#[test]
fn a_current_link_aimed_outside_bin_is_repaired() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    mkdir_mode(&w.root, "/elsewhere/1.4.0", 0o755);
    let cur = w.real("/data/picket/bin/current");
    std::fs::remove_file(&cur).unwrap();
    std::os::unix::fs::symlink(w.real("/elsewhere/1.4.0"), &cur).unwrap();
    w.sys.clear_calls();
    let rep = w.install("1.4.0", false).unwrap();
    assert_eq!(w.current().as_deref(), Some("1.4.0"), "{:?}", rep.actions);
    // The running services may run other binaries: they restart.
    let calls = mutating(&w.sys.calls());
    assert!(
        calls.contains(&"systemctl restart picket-edge.service".to_string()),
        "{calls:?}"
    );
    assert_eq!(w.version_dirs(), ["1.4.0"]);
}

/// `install` never creates `edge.json`; without one it uses the defaults and says how to write
/// it (edge-unifi.md §2 step 4).
#[test]
fn a_missing_edge_json_is_not_created_and_named_in_a_warning() {
    let w = World::new();
    std::fs::remove_file(w.real("/data/picket/etc/edge.json")).unwrap();
    let rep = w.install("1.4.0", false).unwrap();
    assert!(!w.exists("/data/picket/etc/edge.json"));
    assert_eq!(rep.warnings.len(), 1, "{:?}", rep.warnings);
    assert!(
        rep.warnings[0].contains("run `/data/picket/bin/current/picket-edge setup`"),
        "{:?}",
        rep.warnings
    );
    assert!(
        w.unit_text(EDGE)
            .unwrap()
            .contains("--data-dir /data/picket/var\n")
    );
    assert!(!w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-"));
    assert_eq!(w.sys.state(EDGE), "active");
}

#[test]
fn edge_json_link_is_refused() {
    let w = World::new();
    std::fs::remove_file(w.real("/data/picket/etc/edge.json")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", w.real("/data/picket/etc/edge.json")).unwrap();
    let e = w.install("1.4.0", false).unwrap_err().to_string();
    assert!(e.contains("edge.json"), "{e}");
}

mod ssd {
    use super::*;

    #[test]
    fn not_mounted_or_same_filesystem_is_skipped() {
        let w = ssd_world();
        w.sys.st.borrow_mut().mountinfo = crate::testing::DEFAULT_MOUNTINFO
            .lines()
            .take(2)
            .collect::<Vec<_>>()
            .join("\n");
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains("/volume1 isn't under a separate mount point")
                    && x.contains("update ssd_dir in edge.json")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists("/volume1/.picket"));
        assert!(!w.exists("/data/picket/var/ssd-id"));
        // The unit still lists the mount point, so a drive mounted later is visible.
        assert!(w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-/volume1\n"));

        let w = World::new();
        w.write_edge_json(Some("/data/.picket"));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("same filesystem")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists("/data/.picket"));
    }

    #[test]
    fn second_run_is_quiet_and_keeps_the_id() {
        let w = ssd_world();
        w.install("1.4.0", false).unwrap();
        let id = std::fs::read_to_string(w.real("/data/picket/var/ssd-id")).unwrap();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.actions.is_empty(), "{:?}", rep.actions);
        assert_eq!(
            std::fs::read_to_string(w.real("/data/picket/var/ssd-id")).unwrap(),
            id
        );
    }

    /// UniFi formatted the drive: a re-run makes the folder again with the same id, so the edge
    /// recognises the drive as its own (edge-unifi.md §1, §8).
    #[test]
    fn a_formatted_drive_gets_its_folder_and_the_same_id_back() {
        let w = ssd_world();
        w.install("1.4.0", false).unwrap();
        let id = std::fs::read_to_string(w.real("/data/picket/var/ssd-id")).unwrap();
        std::fs::remove_dir_all(w.real("/volume1/.picket")).unwrap();
        w.sys.clear_calls();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert_eq!(
            std::fs::read_to_string(w.real("/volume1/.picket/.picket-ssd")).unwrap(),
            id
        );
        assert_eq!(
            std::fs::read_to_string(w.real("/data/picket/var/ssd-id")).unwrap(),
            id
        );
        for sub in ["bundles", "spool", "verdicts", "logs"] {
            assert!(w.exists(format!("/volume1/.picket/{sub}")), "{sub}");
        }
        assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());
    }

    #[test]
    fn a_symlinked_marker_is_never_written_through() {
        let w = ssd_world();
        w.install("1.4.0", false).unwrap();
        std::fs::remove_file(w.real("/volume1/.picket/.picket-ssd")).unwrap();
        std::fs::write(w.real("/victim"), "keep").unwrap();
        std::os::unix::fs::symlink(w.real("/victim"), w.real("/volume1/.picket/.picket-ssd")).unwrap();
        w.sys.clear_calls();
        let rep = w.install("1.4.0", false).unwrap();
        assert_eq!(std::fs::read_to_string(w.real("/victim")).unwrap(), "keep");
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains(".picket-ssd") && x.contains("not a regular file")),
            "{:?}",
            rep.warnings
        );
        assert!(
            !w.sys.calls().iter().any(|c| c.contains(".picket-ssd")),
            "{:?}",
            w.sys.calls()
        );
        assert_eq!(w.sys.state(EDGE), "active");
    }

    #[test]
    fn a_foreign_marker_is_left_alone() {
        let w = ssd_world();
        mkdir_mode(&w.root, "/volume1/.picket", 0o755);
        w.sys.set_owner("/volume1/.picket", 880, 880);
        let foreign = "0123456789abcdef0123456789abcdef\n";
        std::fs::write(w.real("/volume1/.picket/.picket-ssd"), foreign).unwrap();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("another id")),
            "{:?}",
            rep.warnings
        );
        assert_eq!(
            std::fs::read_to_string(w.real("/volume1/.picket/.picket-ssd")).unwrap(),
            foreign
        );
        assert_eq!(w.sys.owner_of("/volume1/.picket/.picket-ssd"), (0, 0));
    }

    #[test]
    fn links_are_never_chowned_through() {
        let w = ssd_world();
        w.install("1.4.0", false).unwrap();
        let id = std::fs::read_to_string(w.real("/data/picket/var/ssd-id")).unwrap();
        // The marker becomes a hard link to a root file; ssd-id a symlink to another.
        std::fs::write(w.real("/etc/shadow"), &id).unwrap();
        std::fs::remove_file(w.real("/volume1/.picket/.picket-ssd")).unwrap();
        std::fs::hard_link(w.real("/etc/shadow"), w.real("/volume1/.picket/.picket-ssd")).unwrap();
        w.sys.clear_calls();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            !w.sys
                .calls()
                .iter()
                .any(|c| c.starts_with("chown /volume1/.picket/.picket-ssd")),
            "{:?}",
            w.sys.calls()
        );
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains(".picket-ssd") && x.contains("hard link")),
            "{:?}",
            rep.warnings
        );
        assert_eq!(w.sys.owner_of("/etc/shadow"), (0, 0));
        assert_eq!(std::fs::metadata(w.real("/etc/shadow")).unwrap().nlink(), 2);

        std::fs::remove_file(w.real("/data/picket/var/ssd-id")).unwrap();
        std::os::unix::fs::symlink("/etc/shadow", w.real("/data/picket/var/ssd-id")).unwrap();
        w.sys.clear_calls();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            !w.sys
                .calls()
                .iter()
                .any(|c| c.starts_with("chown /data/picket/var/ssd-id")),
            "{:?}",
            w.sys.calls()
        );
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains("ssd-id") && x.contains("not a regular file")),
            "{:?}",
            rep.warnings
        );
        assert_eq!(std::fs::read_to_string(w.real("/etc/shadow")).unwrap(), id);
    }

    #[test]
    fn one_bad_entry_does_not_stop_the_install() {
        let w = ssd_world();
        mkdir_mode(&w.root, "/volume1/.picket", 0o755);
        w.sys.set_owner("/volume1/.picket", 880, 880);
        std::os::unix::fs::symlink("/etc", w.real("/volume1/.picket/spool")).unwrap();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains("spool") && x.contains("link")),
            "{:?}",
            rep.warnings
        );
        assert!(w.exists("/volume1/.picket/bundles"));
        assert!(w.exists("/volume1/.picket/verdicts"));
        assert!(w.exists("/volume1/.picket/.picket-ssd"));
        assert_eq!(w.sys.owner_of("/etc"), (0, 0));
        assert!(w.unit_text(EDGE).is_some());
        assert_eq!(w.sys.state(EDGE), "active");
    }

    #[test]
    fn ucgf_nested_and_symlinked_srv_paths_prepare_ssd_and_use_real_mount_point() {
        const VOL: &str = "/volume/01234567-89ab-cdef-0123-456789abcdef";
        const MOUNTINFO: &str = "\
22 1 179:2 / / rw,relatime shared:1 - ext4 /dev/root rw
30 22 179:5 / /data rw,noatime shared:2 - ext4 /dev/mmcblk0p5 rw
40 22 259:1 / /volume/01234567-89ab-cdef-0123-456789abcdef rw,relatime shared:9 - ext4 /dev/md3 rw
";

        // 1. Nested path under `/volume/<uuid>`: `/volume/<uuid>/.srv/picket`.
        let w = World::new();
        mkdir_mode(&w.root, format!("{VOL}/.srv"), 0o755);
        w.sys.st.borrow_mut().mountinfo = MOUNTINFO.into();
        w.write_edge_json(Some(&format!("{VOL}/.srv/picket")));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert!(w.exists(format!("{VOL}/.srv/picket/.picket-ssd")));
        assert!(w.exists(format!("{VOL}/.srv/picket/bundles")));
        // Both installed unit and `units` output point ReadWritePaths at the real mount point.
        let want_rw = format!("ReadWritePaths=-{VOL}\n");
        assert!(w.unit_text(EDGE).unwrap().contains(&want_rw));
        assert!(w.units()[EDGE].contains(&want_rw));
        assert!(!w.unit_text(EDGE).unwrap().contains(".srv"));

        // 2. Symlinked `/srv -> /volume/<uuid>/.srv` with `ssd_dir = "/srv/picket"`.
        let w = World::new();
        mkdir_mode(&w.root, format!("{VOL}/.srv"), 0o755);
        std::os::unix::fs::symlink(format!("{VOL}/.srv"), w.real("/srv")).unwrap();
        w.sys.st.borrow_mut().mountinfo = MOUNTINFO.into();
        w.write_edge_json(Some("/srv/picket"));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert!(w.exists(format!("{VOL}/.srv/picket/.picket-ssd")));
        assert!(w.exists(format!("{VOL}/.srv/picket/spool")));
        assert_eq!(w.sys.owner_of(&format!("{VOL}/.srv/picket")), (880, 880));
        assert!(w.unit_text(EDGE).unwrap().contains(&want_rw));
        assert!(w.units()[EDGE].contains(&want_rw));
        assert!(!w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-/srv"));

        // 3. Symlinked `/srv` when the SSD isn't mounted (dangling link): warns & skips SSD prep.
        let w = World::new();
        std::os::unix::fs::symlink(format!("{VOL}/.srv"), w.real("/srv")).unwrap();
        w.sys.st.borrow_mut().mountinfo = "\
22 1 179:2 / / rw,relatime shared:1 - ext4 /dev/root rw
30 22 179:5 / /data rw,noatime shared:2 - ext4 /dev/mmcblk0p5 rw
"
        .into();
        w.write_edge_json(Some("/srv/picket"));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains("can't resolve /srv") && x.contains("not preparing /srv/picket")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists("/data/picket/var/ssd-id"));
        // Legitimate unmounted `/srv -> /volume/<uuid>/.srv` keeps the configured-parent fallback
        // so a drive mounted later becomes writable on restart.
        assert!(w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-/srv\n"));
        assert!(w.units()[EDGE].contains("ReadWritePaths=-/srv\n"));

        // 4. Symlinked `/srv` escaping into a root-owned directory is refused and emits NO
        // `ReadWritePaths` for either `/data` or `/srv` (preventing systemd from following `/srv`
        // into a root-owned path under `ProtectSystem=strict`).
        let w = World::new();
        mkdir_mode(&w.root, "/data/picket/helper", 0o755);
        std::os::unix::fs::symlink("/data/picket/helper", w.real("/srv")).unwrap();
        w.sys.st.borrow_mut().mountinfo = MOUNTINFO.into();
        w.write_edge_json(Some("/srv/picket"));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("overlaps /data/picket")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists("/data/picket/helper/picket"));
        let unit = w.unit_text(EDGE).unwrap();
        assert!(!unit.contains("ReadWritePaths=-/data\n"), "{unit}");
        assert!(!unit.contains("ReadWritePaths=-/srv"), "{unit}");
        assert!(!w.units()[EDGE].contains("ReadWritePaths=-/srv"));

        // 5. Even a dangling `/srv` pointing into a root-owned directory emits NO `ReadWritePaths=-/srv`.
        let w = World::new();
        std::os::unix::fs::symlink("/etc/systemd/system/missing", w.real("/srv")).unwrap();
        w.sys.st.borrow_mut().mountinfo = MOUNTINFO.into();
        w.write_edge_json(Some("/srv/picket"));
        let _rep = w.install("1.4.0", false).unwrap();
        let unit = w.unit_text(EDGE).unwrap();
        assert!(!unit.contains("ReadWritePaths=-/srv"), "{unit}");
        assert!(!w.units()[EDGE].contains("ReadWritePaths=-/srv"));

        // 7. Symlinked `/srv` pointing onto `data_dir`'s filesystem (`/data/other`) emits NO
        // `ReadWritePaths=-/srv`.
        let w = World::new();
        mkdir_mode(&w.root, "/data/other", 0o755);
        std::os::unix::fs::symlink("/data/other", w.real("/srv")).unwrap();
        w.sys.st.borrow_mut().mountinfo = MOUNTINFO.into();
        w.write_edge_json(Some("/srv/picket"));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("same filesystem")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists("/data/other/picket"));
        let unit = w.unit_text(EDGE).unwrap();
        assert!(!unit.contains("ReadWritePaths=-/srv"), "{unit}");
        assert!(!unit.contains("ReadWritePaths=-/data"), "{unit}");
        assert!(!w.units()[EDGE].contains("ReadWritePaths=-/srv"));

        // 8. Unmounted symlinked `/srv` resolving to `/` or an ancestor of root-owned paths
        // (`/etc`, or `/missing/../link_to_etc`) must NOT fall back to
        // `ReadWritePaths=-/srv` (systemd follows symlinks in `ReadWritePaths=`).
        let unmounted_unifi = "\
22 1 179:2 / / rw - ext4 /dev/root rw
30 22 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw
";
        for target in ["/etc", "/", "/missing/../etc_link"] {
            let w = World::new();
            if target.contains("etc_link") {
                std::os::unix::fs::symlink("/etc", w.real("/etc_link")).unwrap();
            }
            std::os::unix::fs::symlink(target, w.real("/srv")).unwrap();
            w.sys.st.borrow_mut().mountinfo = unmounted_unifi.into();
            w.write_edge_json(Some("/srv/picket"));
            let _rep = w.install("1.4.0", false).unwrap();
            let unit = w.unit_text(EDGE).unwrap();
            assert!(!unit.contains("ReadWritePaths=-/srv"), "{target}: {unit}");
            assert!(
                !w.units()[EDGE].contains("ReadWritePaths=-/srv"),
                "{target}: {}",
                w.units()[EDGE]
            );
        }
    }

    const VOLUME: &str = "/volume/01234567-89ab-cdef-0123-456789abcdef";

    /// A Cloud Gateway's own directories: `/srv` links to `.srv` on the drive.
    fn gateway(srv_mode: u32) -> World {
        let w = World::new();
        for (dir, mode) in [
            ("/volume", 0o755),
            (VOLUME, 0o755),
            (&format!("{VOLUME}/.srv"), srv_mode),
        ] {
            mkdir_mode(&w.root, dir, mode);
        }
        std::os::unix::fs::symlink(format!("{VOLUME}/.srv"), w.real("/srv")).unwrap();
        w.sys.st.borrow_mut().mountinfo = format!(
            "22 1 179:2 / / rw - ext4 /dev/root rw\n\
             30 22 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw\n\
             40 22 259:1 / {VOLUME} rw - ext4 /dev/md3 rw\n"
        );
        w
    }

    /// Without an `ssd_dir`, and with the same path written out. The folder at the end is the edge's own
    /// and isn't judged, also when install runs again.
    #[test]
    fn a_gateways_own_directories_pass_the_check_on_the_way_to_the_ssd() {
        for ssd_dir in [None, Some("/srv/picket")] {
            let w = gateway(0o755);
            w.write_edge_json(ssd_dir);
            for _ in 0..2 {
                let rep = w.install("1.4.0", false).unwrap();
                assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
                let picket = format!("{VOLUME}/.srv/picket");
                assert_eq!(w.sys.owner_of(&picket), (880, 880));
                assert_eq!(mode(&w.real(&picket)), 0o750);
                let rw = format!("ReadWritePaths=-{VOLUME}\n");
                assert!(w.unit_text(EDGE).unwrap().contains(&rw));
                assert!(w.units()[EDGE].contains(&rw));
            }
        }
    }

    #[test]
    fn a_directory_others_can_change_on_the_way_to_the_ssd_is_refused() {
        let refused = |w: &World, dir: &str, what: &str| {
            let rep = w.install("1.4.0", false).unwrap();
            assert!(
                rep.warnings.iter().any(
                    |x| x.contains(&format!("{dir} is ")) && x.contains("Correct that directory's owner")
                ),
                "{what}: {:?}",
                rep.warnings
            );
            assert!(
                !w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-/volume"),
                "{what}"
            );
            assert!(!w.units()[EDGE].contains("ReadWritePaths=-/volume"), "{what}");
        };
        for ssd_dir in [None, Some("/srv/picket")] {
            let w = gateway(0o777);
            w.write_edge_json(ssd_dir);
            let srv = format!("{VOLUME}/.srv");
            refused(&w, &srv, &format!("{ssd_dir:?}"));
            assert!(!w.exists(format!("{srv}/picket")));

            // The same after an install that had found nothing wrong.
            let w = gateway(0o755);
            w.write_edge_json(ssd_dir);
            w.install("1.4.0", false).unwrap();
            assert!(w.units()[EDGE].contains("ReadWritePaths=-/volume"));
            mkdir_mode(&w.root, &srv, 0o777);
            assert!(!w.units()[EDGE].contains("ReadWritePaths=-/volume"));
            refused(&w, &srv, &format!("{ssd_dir:?}, later"));
        }
        for (owner, mode) in [(1000, 0o755), (0, 0o775)] {
            let w = World::new();
            mkdir_mode(&w.root, "/volume1/shared", mode);
            mkdir_mode(&w.root, "/volume1/shared/a", 0o755);
            w.sys.set_owner("/volume1/shared", owner, 0);
            w.write_edge_json(Some("/volume1/shared/a/picket"));
            refused(&w, "/volume1/shared", "by hand");
            assert!(!w.exists("/volume1/shared/a/picket"));
        }
    }

    /// The dangling link of a gateway whose drive isn't there: absent, not refused.
    #[test]
    fn an_absent_drive_is_not_a_refused_one() {
        let w = gateway(0o755);
        w.write_edge_json(None);
        w.install("1.4.0", false).unwrap();
        std::fs::remove_dir_all(w.real(VOLUME)).unwrap();
        w.sys.st.borrow_mut().mountinfo = "22 1 179:2 / / rw - ext4 /dev/root rw\n\
             30 22 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw\n"
            .into();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("can't resolve /srv")),
            "{:?}",
            rep.warnings
        );
        assert!(w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-/srv\n"));
    }

    /// Ancestor symlink replacement after validation never redirects writes outside the validated
    /// SSD directory, and unmount/remount or wrong-device races are caught before writing.
    #[test]
    fn ssd_preparation_survives_ancestor_symlink_swap_and_rejects_unmount_races() {
        const VOL: &str = "/volume/00000000-0000-4000-8000-000000000001";
        const MOUNTINFO: &str = "\
22 1 179:2 / / rw,relatime shared:1 - ext4 /dev/root rw
30 22 179:5 / /data rw,noatime shared:2 - ext4 /dev/mmcblk0p5 rw
40 22 259:1 / /volume/00000000-0000-4000-8000-000000000001 rw,relatime shared:9 - ext4 /dev/md3 rw
";

        // 1. Swapping an intermediate directory `a` with a symlink to `/etc` right after
        // validation cannot redirect preparation to `/etc/systemd/system/picket`: `ssd()` operates
        // on the retained directory handle, never reopening by pathname.
        let w = World::new();
        let orig_a = w.real(format!("{VOL}/user/a"));
        let moved_a = w.real(format!("{VOL}/user/a.orig"));
        mkdir_mode(&w.root, format!("{VOL}/user/a/systemd/system"), 0o755);
        w.sys.st.borrow_mut().mountinfo = MOUNTINFO.into();
        w.write_edge_json(Some(&format!("{VOL}/user/a/systemd/system/picket")));
        let orig_a_clone = orig_a.clone();
        let moved_a_clone = moved_a.clone();
        w.sys.on_checkpoint("ssd_parent_validated", move |_sys| {
            std::fs::rename(&orig_a_clone, &moved_a_clone).unwrap();
            std::os::unix::fs::symlink("/etc", &orig_a_clone).unwrap();
        });
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert!(
            !w.exists("/etc/systemd/system/picket"),
            "symlink swap must never write into /etc/systemd/system"
        );
        assert!(
            moved_a.join("systemd/system/picket/.picket-ssd").exists(),
            "preparation stayed pinned to the original opened SSD directory"
        );

        // 2. Unmount between opening the parent and checking mountinfo refuses without writing.
        let w = World::new();
        mkdir_mode(&w.root, format!("{VOL}/.srv"), 0o755);
        w.sys.st.borrow_mut().mountinfo = MOUNTINFO.into();
        w.write_edge_json(Some(&format!("{VOL}/.srv/picket")));
        w.sys.on_checkpoint("ssd_parent_opened", move |sys| {
            sys.st.borrow_mut().mountinfo = "\
22 1 179:2 / / rw,relatime shared:1 - ext4 /dev/root rw
30 22 179:5 / /data rw,noatime shared:2 - ext4 /dev/mmcblk0p5 rw
"
            .into();
        });
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains("isn't under a separate mount point")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists(format!("{VOL}/.srv/picket")));

        // 3. Parent opened on rootfs (mount id 22) while mountinfo claims SSD (mount id 40)
        // (unmounted at open, remounted before mountinfo) is caught by the opened handle's mount ID.
        let w = World::new();
        mkdir_mode(&w.root, format!("{VOL}/.srv"), 0o755);
        w.sys.st.borrow_mut().mountinfo = MOUNTINFO.into();
        w.sys.set_mount_id(&format!("{VOL}/.srv"), 22);
        w.write_edge_json(Some(&format!("{VOL}/.srv/picket")));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains("is on mount 22 instead of")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists(format!("{VOL}/.srv/picket")));

        // 4. A submount at `ssd_dir` itself (different mount ID from its parent, whether owned by
        // picket or root) is refused before preparing subdirectories or emitting `ReadWritePaths`
        // in either `install` or `units`.
        for (owner, want_warn) in [
            ((880, 880), "is on mount 30 instead of"),
            ((0, 0), "owned by uid 0"),
        ] {
            let w = World::new();
            mkdir_mode(&w.root, format!("{VOL}/.srv/picket"), 0o755);
            w.sys.st.borrow_mut().mountinfo = MOUNTINFO.into();
            w.sys.set_owner(&format!("{VOL}/.srv/picket"), owner.0, owner.1);
            w.sys.set_mount_id(&format!("{VOL}/.srv/picket"), 30);
            w.write_edge_json(Some(&format!("{VOL}/.srv/picket")));
            let rep = w.install("1.4.0", false).unwrap();
            assert!(
                rep.warnings.iter().any(|x| x.contains(want_warn)),
                "{owner:?}: {:?}",
                rep.warnings
            );
            assert!(!w.exists(format!("{VOL}/.srv/picket/.picket-ssd")));
            assert!(!w.exists(format!("{VOL}/.srv/picket/bundles")));
            assert!(
                !w.unit_text(EDGE)
                    .unwrap()
                    .contains(&format!("ReadWritePaths=-{VOL}"))
            );
            assert!(!w.units()[EDGE].contains(&format!("ReadWritePaths=-{VOL}")));
        }

        // 5. If `/srv` switches from mount A to mount B between `load_settings` and `ssd()`, the
        // rendered unit grants `ReadWritePaths` to mount B (the mount actually prepared), not A.
        const VOL_A: &str = "/volume/00000000-0000-4000-8000-00000000000a";
        const VOL_B: &str = "/volume/00000000-0000-4000-8000-00000000000b";
        const TWO_MOUNTS: &str = "\
22 1 179:2 / / rw,relatime shared:1 - ext4 /dev/root rw
30 22 179:5 / /data rw,noatime shared:2 - ext4 /dev/mmcblk0p5 rw
40 22 259:1 / /volume/00000000-0000-4000-8000-00000000000a rw,relatime shared:9 - ext4 /dev/md3 rw
41 22 259:2 / /volume/00000000-0000-4000-8000-00000000000b rw,relatime shared:10 - ext4 /dev/md4 rw
";
        let w = World::new();
        mkdir_mode(&w.root, format!("{VOL_A}/.srv"), 0o755);
        mkdir_mode(&w.root, format!("{VOL_B}/.srv"), 0o755);
        std::os::unix::fs::symlink(format!("{VOL_A}/.srv"), w.real("/srv")).unwrap();
        w.sys.st.borrow_mut().mountinfo = TWO_MOUNTS.into();
        w.write_edge_json(Some("/srv/picket"));
        let srv_real = w.real("/srv");
        w.sys.on_checkpoint("before_ssd", move |_sys| {
            std::fs::remove_file(&srv_real).unwrap();
            std::os::unix::fs::symlink(format!("{VOL_B}/.srv"), &srv_real).unwrap();
        });
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert!(w.exists(format!("{VOL_B}/.srv/picket/.picket-ssd")));
        assert!(!w.exists(format!("{VOL_A}/.srv/picket")));
        let unit = w.unit_text(EDGE).unwrap();
        assert!(unit.contains(&format!("ReadWritePaths=-{VOL_B}\n")), "{unit}");
        assert!(!unit.contains(&format!("ReadWritePaths=-{VOL_A}\n")), "{unit}");

        // 6. Symlinked `data_dir` resolving inside `ssd_dir` is rejected as overlapping even when
        // the resolved `data_dir` sits on a separate mount: `install` reaches `ssd()` and emits
        // the resolved-data overlap warning without preparing the SSD, and neither `install` nor
        // `units` emits `ReadWritePaths=-{VOL}`.
        let w = World::new();
        crate::testing::mkdir_mode(&w.root, format!("{VOL}/.srv/picket/var"), 0o755);
        w.sys.set_owner("/state-link/var", 880, 880);
        std::os::unix::fs::symlink(
            format!("{}/.srv/picket", VOL.trim_start_matches('/')),
            w.real("/state-link"),
        )
        .unwrap();
        w.sys.st.borrow_mut().mountinfo =
            format!("{MOUNTINFO}45 40 179:9 / {VOL}/.srv/picket/var rw,noatime - ext4 /dev/mmcblk0p9 rw\n");
        std::fs::write(
            w.real("/data/picket/etc/edge.json"),
            format!(
                "{{\"core_url\": \"https://192.0.2.20:7443\", \"ssd_dir\": \"{VOL}/.srv/picket\", \"release_keys\": [\"{}\"], \"data_dir\": \"/state-link/var\"}}\n",
                w.keys.pub_b64
            ),
        )
        .unwrap();
        assert!(!w.units()[EDGE].contains(&format!("ReadWritePaths=-{VOL}\n")));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains("resolves to") && x.contains("overlaps data_dir")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists(format!("{VOL}/.srv/picket/.picket-ssd")));
        assert!(
            !w.unit_text(EDGE)
                .unwrap()
                .contains(&format!("ReadWritePaths=-{VOL}\n"))
        );

        // 7. An overmount at `VOL` (id 50) hiding an older mount (id 40) and its child mount at
        // `VOL/.srv` (id 41) still validates and prepares on the visible overmount (id 50).
        let w = World::new();
        mkdir_mode(&w.root, format!("{VOL}/.srv"), 0o755);
        w.sys.st.borrow_mut().mountinfo = format!(
            "22 1 179:2 / / rw - ext4 /dev/root rw\n\
             30 22 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw\n\
             40 22 259:1 / {VOL} rw - ext4 /dev/md3 rw\n\
             41 40 259:2 / {VOL}/.srv rw - ext4 /dev/md4 rw\n\
             50 40 259:3 / {VOL} rw - ext4 /dev/md5 rw\n"
        );
        w.write_edge_json(Some(&format!("{VOL}/.srv/picket")));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert!(w.exists(format!("{VOL}/.srv/picket/.picket-ssd")));
        assert!(
            w.unit_text(EDGE)
                .unwrap()
                .contains(&format!("ReadWritePaths=-{VOL}\n"))
        );

        // 8. An unreadable mount table is treated as `Forbidden`, never falling back to
        // `ReadWritePaths=-<parent>` (since filesystem separation from `data_dir` can't be verified).
        let w = World::new();
        mkdir_mode(&w.root, format!("{VOL}/.srv"), 0o755);
        w.sys.st.borrow_mut().fail_mountinfo = true;
        w.write_edge_json(Some(&format!("{VOL}/.srv/picket")));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings
                .iter()
                .any(|x| x.contains("can't read the mount table")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists(format!("{VOL}/.srv/picket")));
        assert!(
            !w.unit_text(EDGE)
                .unwrap()
                .contains(&format!("ReadWritePaths=-{VOL}"))
        );
        assert!(!w.units()[EDGE].contains(&format!("ReadWritePaths=-{VOL}")));

        // 9. `Purpose::Update` never resolves `ssd_mount` or reads `mountinfo`, so a hung or
        // unreadable mount table cannot stall update recovery.
        let s = crate::platform::load_settings(
            &w.root,
            &crate::platform::LAYOUT,
            &w.sys,
            crate::platform::Purpose::Update,
            None,
        )
        .unwrap();
        assert_eq!(s.ssd_dir.as_deref(), Some(format!("{VOL}/.srv/picket").as_str()));
        assert_eq!(s.ssd_mount, crate::platform::SsdMount::FallbackParent);

        // 10. A tmpfs mount (e.g. `/run`) is never accepted as an SSD mount, either directly
        // (`/run/picket` -> Forbidden) or for a nested path (`/run/media/ssd/picket` -> unmounted,
        // skips prep without writing to tmpfs or granting `ReadWritePaths=-/run`).
        let tmpfs_mounts = "\
22 1 179:2 / / rw - ext4 /dev/root rw
30 22 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw
31 22 0:25 / /run rw - tmpfs tmpfs rw
";
        let w = World::new();
        mkdir_mode(&w.root, "/run/media/ssd", 0o755);
        w.sys.st.borrow_mut().mountinfo = tmpfs_mounts.into();
        w.write_edge_json(Some("/run/media/ssd/picket"));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("tmpfs")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists("/run/media/ssd/picket"));
        assert!(!w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-/run\n"));
        assert!(!w.units()[EDGE].contains("ReadWritePaths=-/run\n"));

        let w = World::new();
        mkdir_mode(&w.root, "/run", 0o755);
        w.sys.st.borrow_mut().mountinfo = tmpfs_mounts.into();
        w.write_edge_json(Some("/run/picket"));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("tmpfs")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists("/run/picket"));
        assert!(!w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-/run"));
        assert!(!w.units()[EDGE].contains("ReadWritePaths=-/run"));
    }
}

/// A run stopped after the switch (here a restart request that fails) leaves units running the
/// old binaries. The re-run still owes those restarts and makes them, then a third run is quiet
/// (edge-unifi.md §2: a re-run repairs an install; step 6; README §2 Restarts).
#[test]
fn a_rerun_makes_the_restarts_an_interrupted_install_owed() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    w.sys.fail("systemctl restart picket-edge.service", 1);
    assert!(w.install("1.5.0", false).is_err());
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    w.sys.clear_calls();
    w.install("1.5.0", false).unwrap();
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service"
        ]
    );
    w.sys.clear_calls();
    let rep = w.install("1.5.0", false).unwrap();
    assert!(rep.actions.is_empty(), "{:?}", rep.actions);
    assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());

    // An account conflict leaves the installed version intact until the admin frees the IDs.
    let passwd = std::fs::read_to_string(w.real("/etc/passwd")).unwrap();
    let without_picket: String = passwd
        .lines()
        .filter(|l| !l.starts_with("picket:"))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(w.real("/etc/passwd"), &without_picket).unwrap();
    w.sys.st.borrow_mut().sysusers_conflict = true;
    w.sys.clear_calls();
    assert!(w.install("1.7.0", false).is_err());
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert!(!w.exists("/data/picket/bin/1.7.0"));
    std::fs::write(w.real("/etc/passwd"), &without_picket).unwrap();
    w.sys.st.borrow_mut().sysusers_conflict = false;
    w.sys.clear_calls();
    w.install("1.7.0", false).unwrap();
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service"
        ]
    );
    w.assert_own_service_untouched();
}

/// A run stopped after writing a unit but before its reload and restart: the re-run finds the
/// file already right, and still reloads, re-enables and restarts it (edge-unifi.md §2 steps 5
/// and 6).
#[test]
fn a_rerun_reloads_and_restarts_units_an_interrupted_install_wrote() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    let edge = w.unit_text(EDGE).unwrap();
    // An edit an admin loaded.
    w.write_unit(EDGE, &format!("{edge}# local edit\n"));
    w.sys.systemctl(&["daemon-reload"]).unwrap();
    w.sys.fail("systemctl daemon-reload", 1);
    assert!(w.install("1.4.0", false).is_err());
    assert_eq!(w.unit_text(EDGE).unwrap(), edge);
    w.sys.clear_calls();
    w.install("1.4.0", false).unwrap();
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl daemon-reload",
            "systemctl reenable picket-edge.service",
            "systemctl restart picket-edge.service",
        ]
    );
    w.assert_own_service_untouched();
}

/// `install` copies only from a directory nobody but root can change, and never through a link,
/// so picket-edge can't swap in its own picket-edge-update for the next update to run as root.
#[test]
fn a_source_directory_others_can_change_is_refused() {
    let install_from = |w: &World, src: &Path| {
        crate::install::install(
            &w.root,
            &w.sys,
            &crate::install::InstallOptions {
                force: false,
                src_dir: src.to_path_buf(),
                version: "1.4.0".into(),
            },
        )
    };
    let w = World::new();
    let parent = Path::new("/stage");
    let src = Path::new("/stage/picket-edge-1.4.0");
    for b in crate::release::BINARIES {
        w.write_src_binary(src, b, format!("#!{b} 1.4.0\n"));
    }
    let refused = |w: &World, path: &Path, why: &str| {
        let e = install_from(w, path).unwrap_err().to_string();
        assert!(e.contains(why), "{e}");
        assert!(!w.exists("/data/picket/bin"), "nothing changed: {e}");
    };

    // Owned by picket (the edge's own releases/<version>/, say), or under such a directory.
    w.sys.set_owner("/stage/picket-edge-1.4.0", 880, 880);
    refused(&w, src, "owned by uid 880");
    w.sys.set_owner("/stage/picket-edge-1.4.0", 0, 0);
    w.sys.set_owner("/stage", 880, 880);
    refused(&w, src, "owned by uid 880");
    w.sys.set_owner("/stage", 0, 0);
    // Unsafe ancestor mode (group-writable, non-sticky).
    std::fs::set_permissions(w.real(parent), std::fs::Permissions::from_mode(0o775)).unwrap();
    refused(&w, src, "writable by group or others");
    std::fs::set_permissions(w.real(parent), std::fs::Permissions::from_mode(0o755)).unwrap();
    // Unsafe source directory mode (group-writable).
    std::fs::set_permissions(w.real(src), std::fs::Permissions::from_mode(0o775)).unwrap();
    refused(&w, src, "writable by group or others");
    std::fs::set_permissions(w.real(src), std::fs::Permissions::from_mode(0o755)).unwrap();
    // Unsafe binary owner and mode.
    let bin_logical = "/stage/picket-edge-1.4.0/picket-edge-update";
    let bin_real = w.real(bin_logical);
    w.sys.set_owner(bin_logical, 880, 880);
    refused(&w, src, "owned by uid 880");
    w.sys.set_owner(bin_logical, 0, 0);
    std::fs::set_permissions(&bin_real, std::fs::Permissions::from_mode(0o664)).unwrap();
    refused(&w, src, "writable by group or others");
    std::fs::set_permissions(&bin_real, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A binary that is a link, even to the right content.
    crate::testing::write_mode(w.real("/elsewhere"), "#!picket-edge-update 1.4.0\n", 0o755);
    std::fs::remove_file(&bin_real).unwrap();
    std::os::unix::fs::symlink(w.real("/elsewhere"), &bin_real).unwrap();
    refused(&w, src, "picket-edge-update");
    // A symlink through an unsafe ancestor directory is refused too.
    std::fs::remove_file(&bin_real).unwrap();
    w.write_src_binary(src, "picket-edge-update", "#!picket-edge-update 1.4.0\n");
    crate::testing::mkdir_mode(&w.root, "/unsafe-hop", 0o775);
    std::os::unix::fs::symlink("/stage/picket-edge-1.4.0", w.real("/unsafe-hop/link")).unwrap();
    refused(&w, Path::new("/unsafe-hop/link"), "writable by group or others");

    // A root-only directory, under a sticky world-writable one like /tmp, is fine.
    std::fs::set_permissions(w.real(parent), std::fs::Permissions::from_mode(0o1777)).unwrap();
    install_from(&w, src).unwrap();
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
}

/// An existing `ssd_dir` or subfolder is never chowned: install creates them only if missing,
/// and leaves one owned by anyone but picket alone, with no marker, so a UniFi folder named by
/// mistake stays as it was (edge-unifi.md §2 step 4).
#[test]
fn an_existing_ssd_folder_of_someone_else_is_left_alone() {
    use std::os::unix::fs::PermissionsExt;
    let w = ssd_world();
    mkdir_mode(&w.root, "/volume1/.picket/bundles", 0o755);
    std::fs::set_permissions(w.real("/volume1/.picket"), std::fs::Permissions::from_mode(0o755)).unwrap();
    w.sys.set_owner("/volume1/.picket", 0, 0);
    w.sys.set_owner("/volume1/.picket/bundles", 0, 0);
    let rep = w.install("1.4.0", false).unwrap();
    assert!(
        rep.warnings
            .iter()
            .any(|x| x.contains("/volume1/.picket") && x.contains("owned by uid 0")),
        "{:?}",
        rep.warnings
    );
    assert_eq!(w.sys.owner_of("/volume1/.picket"), (0, 0));
    assert_eq!(mode(&w.real("/volume1/.picket")), 0o755);
    assert!(!w.exists("/volume1/.picket/.picket-ssd"));
    assert!(!w.exists("/volume1/.picket/spool"));
    assert!(
        !w.sys.calls().iter().any(|c| c.starts_with("chown /volume1")),
        "{:?}",
        w.sys.calls()
    );
    assert_eq!(w.sys.state(EDGE), "active");
    // Neither `install` nor a later `units` run grants `ReadWritePaths` for a leaf owned by root.
    assert!(!w.unit_text(EDGE).unwrap().contains("ReadWritePaths=-/volume1"));
    assert!(!w.units()[EDGE].contains("ReadWritePaths=-/volume1"));

    // Picket's own folder: missing subfolders are made; one owned by someone else is left alone.
    w.sys.set_owner("/volume1/.picket", 880, 880);
    w.sys.clear_calls();
    let rep = w.install("1.4.0", false).unwrap();
    assert!(
        rep.warnings
            .iter()
            .any(|x| x.contains("/volume1/.picket/bundles") && x.contains("owned by uid 0")),
        "{:?}",
        rep.warnings
    );
    assert_eq!(w.sys.owner_of("/volume1/.picket/bundles"), (0, 0));
    assert_eq!(
        mode(&w.real("/volume1/.picket")),
        0o755,
        "an existing folder keeps its mode"
    );
    for sub in ["spool", "verdicts", "logs"] {
        assert_eq!(w.sys.owner_of(&format!("/volume1/.picket/{sub}")), (880, 880));
    }
    assert!(w.exists("/volume1/.picket/.picket-ssd"));
}

/// Install keeps the mode of picket's existing `logs`, and warns if picket-edge would refuse it.
#[test]
fn an_existing_logs_dir_the_edge_would_refuse_is_warned_about() {
    use std::os::unix::fs::PermissionsExt;
    let w = ssd_world();
    w.install("1.4.0", false).unwrap();
    let logs = w.real("/volume1/.picket/logs");
    for (bits, refused) in [(0o755, true), (0o770, true), (0o750, false), (0o700, false)] {
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(bits)).unwrap();
        w.sys.clear_calls();
        let rep = w.install("1.4.0", false).unwrap();
        if refused {
            let [warning] = rep.warnings.as_slice() else {
                panic!("{bits:o}: {:?}", rep.warnings);
            };
            for part in [
                format!("/volume1/.picket/logs has mode {bits:04o}"),
                "owned by picket with no group-write or other bits".into(),
                "runuser -u picket -- chmod 0750 /volume1/.picket/logs".into(),
            ] {
                assert!(warning.contains(&part), "{bits:o}: {warning}");
            }
        } else {
            assert!(rep.warnings.is_empty(), "{bits:o}: {:?}", rep.warnings);
        }
        assert_eq!(mode(&logs), bits, "an existing folder keeps its mode");
        assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());
    }
}

/// The SSD `install` finds on UniFi without an `ssd_dir`.
mod auto_ssd {
    use super::*;
    use crate::platform::{Purpose, SsdMount, load_settings};

    const VOL: &str = "/volume/01234567-89ab-cdef-0123-456789abcdef";
    const ID: &str = "/data/picket/var/ssd-id";
    const NO_DRIVE: &str = "\
22 1 179:2 / / rw - ext4 /dev/root rw
30 22 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw
";

    fn mounted(vol: &str, fstype: &str, source: &str) -> String {
        format!("{NO_DRIVE}40 22 259:1 / {vol} rw - {fstype} {source} rw\n")
    }

    /// A gateway with `/srv -> <vol>/.srv/` and this mount table.
    fn world(vol: &str, mountinfo: &str) -> World {
        let w = World::new();
        link_srv(&w, vol, mountinfo);
        w
    }

    fn link_srv(w: &World, vol: &str, mountinfo: &str) {
        mkdir_mode(&w.root, format!("{vol}/.srv"), 0o755);
        if w.exists("/srv") {
            std::fs::remove_file(w.real("/srv")).unwrap();
        }
        std::os::unix::fs::symlink(format!("{vol}/.srv/"), w.real("/srv")).unwrap();
        w.sys.st.borrow_mut().mountinfo = mountinfo.into();
    }

    /// The SSD's `ReadWritePaths` in the installed unit, which `units` must print too.
    fn granted(w: &World) -> Option<String> {
        let unit = w.unit_text(EDGE).unwrap();
        assert_eq!(w.units()[EDGE], unit, "units renders what install wrote");
        unit.lines()
            .find_map(|l| l.strip_prefix("ReadWritePaths=-"))
            .map(str::to_owned)
    }

    /// No SSD and nothing said about one.
    fn assert_no_ssd(w: &World, what: &str) {
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            !rep.warnings.iter().any(|x| x.contains("SSD:")),
            "{what}: {:?}",
            rep.warnings
        );
        assert!(!w.exists(ID), "{what}");
        assert!(!w.exists(format!("{VOL}/.srv/picket")), "{what}");
        assert!(!w.exists("/srv/picket"), "{what}");
        assert_eq!(granted(w), None, "{what}");
    }

    #[test]
    fn a_fresh_install_without_edge_json_finds_the_drive() {
        let w = world(VOL, &mounted(VOL, "ext4", "/dev/md3"));
        std::fs::remove_file(w.real("/data/picket/etc/edge.json")).unwrap();
        let rep = w.install("1.4.0", false).unwrap();
        let [warning] = rep.warnings.as_slice() else {
            panic!("{:?}", rep.warnings);
        };
        assert!(
            warning.contains("the gateway's SSD if it has one") && warning.contains("--ssd-dir"),
            "{warning}"
        );
        let id = std::fs::read_to_string(w.real(ID)).unwrap();
        let marker = w.real(format!("{VOL}/.srv/picket/.picket-ssd"));
        assert_eq!(std::fs::read_to_string(marker).unwrap(), id);
        for sub in ["bundles", "spool", "verdicts", "logs"] {
            assert!(w.exists(format!("{VOL}/.srv/picket/{sub}")), "{sub}");
        }
        assert_eq!(granted(&w).as_deref(), Some(VOL));

        w.sys.clear_calls();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.actions.is_empty(), "{:?}", rep.actions);
        assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());
    }

    #[test]
    fn a_gateway_without_a_usable_drive_is_quiet() {
        assert_no_ssd(&World::new(), "/srv missing");

        let w = world(VOL, NO_DRIVE);
        std::fs::remove_dir_all(w.real("/volume")).unwrap();
        assert_no_ssd(&w, "dangling /srv");

        assert_no_ssd(&world(VOL, NO_DRIVE), "/srv on /");

        for (fstype, source) in [
            ("ext4", "/dev/mmcblk0p9"),
            ("ext4", "/dev/mtdblock3"),
            ("ext4", "/dev/loop0"),
            ("ext4", "/dev/zram0"),
            ("nfs4", "192.0.2.10:/export"),
            ("tmpfs", "tmpfs"),
        ] {
            assert_no_ssd(&world(VOL, &mounted(VOL, fstype, source)), source);
        }

        // A drive UniFi OS doesn't keep /srv on: `ssd_dir` can still name it.
        for vol in ["/mnt/usb", "/volume/usb"] {
            let w = world(vol, &mounted(vol, "ext4", "/dev/sda1"));
            assert_no_ssd(&w, vol);
            assert!(!w.exists(format!("{vol}/.srv/picket")), "{vol}");
        }
    }

    /// Only `install` picks up a drive: `units`, which an automatic update runs, doesn't.
    #[test]
    fn a_drive_added_later_waits_for_install() {
        let w = World::new();
        w.install("1.4.0", false).unwrap();
        link_srv(&w, VOL, &mounted(VOL, "ext4", "/dev/md3"));
        w.sys.st.borrow_mut().fail_mountinfo = true;
        assert_eq!(granted(&w), None, "units doesn't look for a drive");
        w.sys.st.borrow_mut().fail_mountinfo = false;
        assert_eq!(granted(&w), None);
        // Nor when the edge, which can write its own data_dir, claims one was recorded.
        std::fs::write(w.real(ID), "0123456789abcdef0123456789abcdef\n").unwrap();
        assert_eq!(granted(&w), None);
        std::fs::remove_file(w.real(ID)).unwrap();

        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert!(w.exists(ID));
        assert_eq!(granted(&w).as_deref(), Some(VOL));
        assert!(
            rep.actions.contains(&format!("restarted {EDGE}")),
            "{:?}",
            rep.actions
        );
    }

    /// A recorded drive that is gone is warned about. `/srv` stays granted only where the drive may
    /// come back.
    #[test]
    fn a_recorded_drive_that_is_missing_is_warned_about() {
        let drive = mounted(VOL, "ext4", "/dev/md3");
        for (what, mountinfo, want) in [
            ("unmounted", NO_DRIVE.to_string(), Some("/srv")),
            ("missing", NO_DRIVE.to_string(), Some("/srv")),
            ("dangling", NO_DRIVE.to_string(), Some("/srv")),
            ("overlap", drive.clone(), None),
            ("same filesystem", drive.clone(), None),
            ("unsupported", mounted(VOL, "tmpfs", "tmpfs"), None),
            ("flash", mounted(VOL, "ext4", "/dev/mmcblk0p9"), None),
            ("another mount", mounted("/volume", "ext4", "/dev/md3"), None),
        ] {
            let w = world(VOL, &drive);
            w.install("1.4.0", false).unwrap();
            let id = std::fs::read_to_string(w.real(ID)).unwrap();
            w.sys.st.borrow_mut().mountinfo = mountinfo;
            let srv = w.real("/srv");
            match what {
                "missing" => std::fs::remove_file(&srv).unwrap(),
                "dangling" => std::fs::remove_dir_all(w.real("/volume")).unwrap(),
                "overlap" | "same filesystem" => {
                    let to = if what == "overlap" {
                        "/data/picket/helper"
                    } else {
                        "/data/other"
                    };
                    mkdir_mode(&w.root, to, 0o755);
                    std::fs::remove_file(&srv).unwrap();
                    std::os::unix::fs::symlink(to, &srv).unwrap();
                }
                _ => {}
            }
            let rep = w.install("1.4.0", false).unwrap();
            let [warning] = rep.warnings.as_slice() else {
                panic!("{what}: {:?}", rep.warnings);
            };
            assert!(warning.contains("SSD:"), "{what}: {warning}");
            assert_eq!(granted(&w).as_deref(), want, "{what}");
            assert_eq!(std::fs::read_to_string(w.real(ID)).unwrap(), id, "{what}");
        }
    }

    #[test]
    fn a_replaced_drive_gets_the_same_id_unless_it_is_another_gateways() {
        const NEW: &str = "/volume/fedcba98-7654-3210-fedc-ba9876543210";
        let w = world(VOL, &mounted(VOL, "ext4", "/dev/md3"));
        w.install("1.4.0", false).unwrap();
        let id = std::fs::read_to_string(w.real(ID)).unwrap();
        link_srv(&w, NEW, &mounted(NEW, "ext4", "/dev/md3"));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert_eq!(granted(&w).as_deref(), Some(NEW));
        let marker = w.real(format!("{NEW}/.srv/picket/.picket-ssd"));
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), id);

        let foreign = "0123456789abcdef0123456789abcdef\n";
        std::fs::write(&marker, foreign).unwrap();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("another id")),
            "{:?}",
            rep.warnings
        );
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), foreign);
    }

    /// Any entry at `ssd-id` counts as a recorded drive, so a damaged one doesn't hide it.
    #[test]
    fn a_damaged_id_still_counts_as_recorded() {
        let w = world(VOL, &mounted(VOL, "ext4", "/dev/md3"));
        w.install("1.4.0", false).unwrap();
        std::fs::remove_file(w.real(ID)).unwrap();
        std::os::unix::fs::symlink("/nowhere", w.real(ID)).unwrap();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("ssd-id")),
            "{:?}",
            rep.warnings
        );
        assert_eq!(granted(&w).as_deref(), Some(VOL));
    }

    /// A folder there that isn't picket's is warned about, and nothing is recorded, so `units`
    /// agrees with `install`.
    #[test]
    fn someone_elses_folder_is_left_alone_and_not_recorded() {
        let w = world(VOL, &mounted(VOL, "ext4", "/dev/md3"));
        std::fs::create_dir(w.real(format!("{VOL}/.srv/picket"))).unwrap();
        let rep = w.install("1.4.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("owned by uid 0")),
            "{:?}",
            rep.warnings
        );
        assert!(!w.exists(ID));
        assert_eq!(granted(&w), None);

        // Picket's own, whatever its group: both accept it.
        w.sys.set_owner(&format!("{VOL}/.srv/picket"), 880, 0);
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert_eq!(granted(&w).as_deref(), Some(VOL));
    }

    #[test]
    fn none_turns_it_off_and_a_path_overrides_it() {
        let w = world(VOL, &mounted(VOL, "ext4", "/dev/md3"));
        w.install("1.4.0", false).unwrap();
        assert_eq!(granted(&w).as_deref(), Some(VOL));

        w.write_edge_json(Some("none"));
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert!(w.exists(ID));
        assert_eq!(granted(&w), None);

        w.write_edge_json(Some(&format!("{VOL}/user/picket")));
        mkdir_mode(&w.root, format!("{VOL}/user"), 0o755);
        let rep = w.install("1.4.0", false).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert!(w.exists(format!("{VOL}/user/picket/.picket-ssd")));
        assert_eq!(granted(&w).as_deref(), Some(VOL));
    }

    /// An update renders no units itself, so it neither looks for `ssd-id` nor reads the mounts.
    #[test]
    fn an_update_ignores_the_drive() {
        let w = world(VOL, &mounted(VOL, "ext4", "/dev/md3"));
        w.install("1.4.0", false).unwrap();
        w.sys.st.borrow_mut().fail_mountinfo = true;
        let s = load_settings(&w.root, &w.layout, &w.sys, Purpose::Update, None).unwrap();
        assert_eq!((s.ssd_dir, s.ssd_mount), (None, SsdMount::FallbackParent));
    }
}
