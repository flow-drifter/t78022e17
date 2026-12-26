//! `picket-edge-update uninstall`: the order of its steps, a failure and a crash at each, and what
//! it must leave alone.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::mode;
use crate::testing::{Crash, World, mkdir_mode, write_mode};
use crate::uninstall::{UninstallOptions, uninstall};
use crate::units::{EDGE, HELPER};

/// Every path below the fake root with its kind and contents, but not the parents of units.
fn tree(w: &World) -> BTreeMap<PathBuf, String> {
    fn walk(dir: &Path, base: &Path, out: &mut BTreeMap<PathBuf, String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            let what = if m.is_dir() {
                walk(&p, base, out);
                "dir".to_owned()
            } else if m.is_symlink() {
                format!("-> {}", std::fs::read_link(&p).unwrap().display())
            } else {
                String::from_utf8_lossy(&std::fs::read(&p).unwrap()).into_owned()
            };
            out.insert(p.strip_prefix(base).unwrap().to_path_buf(), what);
        }
    }
    let mut out = BTreeMap::new();
    walk(&w.real("/"), &w.real("/"), &mut out);
    out
}

/// A gateway before and after the install, with an SSD and things beside Picket's.
fn installed() -> (World, BTreeMap<PathBuf, String>) {
    let w = World::new();
    write_mode(w.real("/volume1/photo"), "mine", 0o644);
    write_mode(w.real("/etc/systemd/system/picket-core.service"), "other", 0o644);
    write_mode(w.real("/run/xtables.lock"), "", 0o600);
    for b in crate::release::BINARIES {
        w.write_src_binary("/src", b, format!("#!{b} 1.4.0\n"));
    }
    std::fs::remove_dir_all(w.real("/data/picket")).unwrap();
    let before = tree(&w);
    mkdir_mode(&w.root, "/data/picket/etc", 0o755);
    w.write_edge_json(Some("/volume1/.picket"));
    w.install("1.4.0", false).unwrap();
    w.sys.set_owner("/run/xtables.lock", 0, 881);
    write_mode(w.real("/data/picket/var/state.json"), "{}", 0o640);
    write_mode(w.real("/volume1/.picket/spool/log"), "queries", 0o640);
    w.sys.clear_calls();
    (w, before)
}

fn run(w: &World, opts: UninstallOptions) -> (Result<(), String>, String) {
    let mut text = String::new();
    let r = uninstall(&w.root, &w.sys, &opts, &mut |l| {
        text.push_str(l);
        text.push('\n');
    });
    (r.map_err(|e| e.to_string()), text)
}

fn yes() -> UninstallOptions {
    UninstallOptions {
        yes: true,
        ..Default::default()
    }
}

#[test]
fn a_preview_names_everything_and_changes_nothing() {
    let (w, _) = installed();
    let before = tree(&w);
    let (r, text) = run(&w, UninstallOptions::default());
    r.unwrap();
    assert_eq!(tree(&w), before);
    assert_eq!(
        w.sys.calls(),
        [
            "picket-edge cleanup-unifi --include-profile-objects as 880:880",
            "picket-edge remove-ap-guards as 880:880",
        ]
    );
    for want in [
        "/etc/systemd/system/picket-edge.service",
        "/volume1/.picket",
        "/data/picket/var",
        "/data/picket\n",
        "user and group picket-helper",
        "UniFi's own resolver answers",
        "goes with its members. --keep-profile-objects",
        "Nothing was changed",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    w.sys.fail("picket-edge remove-ap-guards", 1);
    let (r, _) = run(&w, UninstallOptions::default());
    assert!(r.unwrap_err().contains("would stop"));
    assert_eq!(tree(&w), before);
}

/// It waits for an update or install that runs, and changes nothing if that doesn't end. A preview
/// needs no lock.
#[test]
fn it_never_runs_beside_an_update() {
    let (w, _) = installed();
    let before = tree(&w);
    let holder = std::fs::File::open(w.real("/data/picket/bin/.lock")).unwrap();
    holder.lock().unwrap();
    run(&w, UninstallOptions::default()).0.unwrap();
    let (r, _) = run(&w, yes());
    let e = r.unwrap_err();
    assert!(e.contains("nothing was changed"), "{e}");
    assert_eq!(tree(&w), before);
    drop(holder);
    run(&w, yes()).0.unwrap();
}

/// Whatever a run cut short left behind, the next run still finds and names.
#[test]
fn a_single_leftover_is_still_something_to_remove() {
    let edge_unit = "/etc/systemd/system/picket-edge.service";
    let accounts = |w: &World| {
        write_mode(
            w.real("/etc/passwd"),
            "root:x:0:0::/root:/bin/sh\npicket:x:880:880::/:/x\n",
            0o644,
        );
        write_mode(w.real("/etc/group"), "root:x:0:\npicket:x:880:\n", 0o644);
    };
    let clean = || {
        let w = World::new();
        std::fs::remove_dir_all(w.real("/data/picket")).unwrap();
        w
    };
    let (r, text) = run(&clean(), yes());
    r.unwrap();
    assert!(text.contains("nothing to remove"), "{text}");
    type Leftover<'a> = (&'a str, &'a dyn Fn(&World));
    let leave: [Leftover<'_>; 3] = [
        ("the user and group picket", &accounts),
        (edge_unit, &|w| {
            write_mode(w.real(edge_unit), "[Service]\n", 0o644)
        }),
        ("/data/picket", &|w| mkdir_mode(&w.root, "/data/picket", 0o755)),
    ];
    for (what, make) in leave {
        let w = clean();
        make(&w);
        let (_, text) = run(&w, UninstallOptions::default());
        assert!(!text.contains("nothing to remove"), "{what}: {text}");
        assert!(text.contains(what), "{what}: {text}");
    }
}

/// An update runs as root on the settings of `edge.json`, so nobody else may be able to replace it: not
/// even through a folder above it.
#[test]
fn edge_json_is_trusted_only_below_folders_of_root() {
    use std::os::unix::fs::PermissionsExt;
    let (w, _) = installed();
    let check = || crate::platform::edge_json_trusted(&w.root, &crate::platform::LAYOUT, &w.sys);
    check().unwrap();
    for dir in ["/data/picket/etc", "/data/picket", "/data", "/"] {
        let path = w.real(dir);
        let was = std::fs::metadata(&path).unwrap().permissions();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        check().unwrap_err();
        std::fs::set_permissions(&path, was).unwrap();
        check().unwrap();
        w.sys.set_owner(dir, 880, 880);
        check().unwrap_err();
        w.sys.set_owner(dir, 0, 0);
    }
}

/// The updater never starts, stops or restarts its own service, which would end the update.
#[test]
fn the_updaters_own_service_is_never_controlled() {
    let w = World::new();
    let sd = crate::systemd::Systemd { sys: &w.sys };
    w.sys.clear_calls();
    sd.start(crate::units::UPDATE_SERVICE).unwrap_err();
    sd.stop(crate::units::UPDATE_SERVICE).unwrap_err();
    sd.restart(crate::units::UPDATE_SERVICE).unwrap_err();
    assert_eq!(w.sys.calls(), Vec::<String>::new());
}

#[test]
fn it_restores_the_state_before_the_install_in_an_order_that_keeps_dns_working() {
    let (w, before) = installed();
    let (r, text) = run(&w, yes());
    r.unwrap();
    assert_eq!(tree(&w), before, "{text}");
    assert_eq!(w.sys.owner_of("/run/xtables.lock"), (0, 0));
    assert_eq!(mode(&w.real("/run/xtables.lock")), 0o600);
    let calls: Vec<String> = w
        .sys
        .calls()
        .into_iter()
        .filter(|c| !c.starts_with("checkpoint "))
        .collect();
    assert_eq!(
        calls,
        [
            "systemctl enable picket-edge-helper.service",
            "systemctl start picket-edge-helper.service",
            "picket-edge-helper dns-bypass on",
            "systemctl disable --now picket-edge-accounts.service",
            "systemctl disable --now picket-edge-names.path",
            "systemctl disable --now picket-edge-names.service",
            "systemctl disable --now picket-edge-timesync.path",
            "systemctl disable --now picket-edge-timesync.service",
            "systemctl disable --now picket-edge-update.path",
            "systemctl stop picket-edge-update.service",
            "systemctl disable --now picket-edge.service",
            "picket-edge cleanup-unifi --include-profile-objects --yes as 880:880",
            "picket-edge remove-ap-guards --yes as 880:880",
            "picket-edge-helper wait-redirects-gone --state-dir /data/picket/helper",
            "systemctl disable --now picket-edge-helper.service",
            "picket-edge-helper remove --state-dir /data/picket/helper",
            "chown /run/xtables.lock 0:0",
            "systemctl daemon-reload",
            "systemctl reset-failed picket-edge-accounts.service picket-edge-helper.service \
             picket-edge-names.path picket-edge-names.service picket-edge-timesync.path \
             picket-edge-timesync.service picket-edge-update.path picket-edge-update.service \
             picket-edge.service",
            "userdel picket-helper",
            "userdel picket",
        ]
    );
    // Again: nothing to do, and nothing run.
    w.sys.clear_calls();
    let (r, text) = run(&w, yes());
    r.unwrap();
    assert!(text.contains("nothing to remove"), "{text}");
    assert_eq!(w.sys.calls(), Vec::<String>::new());
    assert_eq!(tree(&w), before);
}

/// Each step fails once: the run stops with the program that finishes the job still there, and the
/// next run leaves the state before the install.
#[test]
fn a_failure_at_any_step_is_finished_by_the_next_run() {
    // (the step, whether the units and the edge's data must still be there after it failed)
    for (step, kept) in [
        ("systemctl start picket-edge-helper.service", true),
        ("picket-edge-helper dns-bypass on", true),
        ("systemctl stop picket-edge-update.service", true),
        ("systemctl disable --now picket-edge.service", true),
        ("picket-edge cleanup-unifi", true),
        ("picket-edge remove-ap-guards", true),
        ("picket-edge-helper wait-redirects-gone", true),
        ("systemctl disable --now picket-edge-helper.service", true),
        ("picket-edge-helper remove", true),
        ("systemctl daemon-reload", false),
        ("userdel picket-helper", false),
        ("userdel picket", false),
    ] {
        let (w, before) = installed();
        w.sys.fail(step, 1);
        let (r, _) = run(&w, yes());
        r.expect_err(step);
        assert!(w.exists("/data/picket/bin/1.4.0/picket-edge-update"), "{step}");
        if kept {
            assert!(w.exists("/data/picket/var/state.json"), "{step}");
            assert!(w.exists("/volume1/.picket/spool/log"), "{step}");
            assert!(
                w.unit_text(EDGE).is_some() && w.unit_text(HELPER).is_some(),
                "{step}"
            );
        }
        if step.starts_with("picket-edge-helper dns-bypass") {
            assert_eq!(w.sys.state(EDGE), "active", "DNS would stop with it");
        }
        let (r, text) = run(&w, yes());
        r.unwrap_or_else(|e| panic!("{step}: {e}"));
        assert_eq!(tree(&w), before, "{step}: {text}");
    }
}

#[test]
fn a_run_cut_short_while_deleting_is_finished_by_the_next() {
    for at in ["uninstall_ssd", "uninstall_data", "uninstall_dirs"] {
        let (w, before) = installed();
        w.sys.st.borrow_mut().crash_at = Some((at.into(), 1));
        let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&w, yes()))).unwrap_err();
        assert!(crash.is::<Crash>());
        // The fake keeps owners by path, so it loses this one's at the rename.
        w.sys.set_owner("/data/picket/var.uninstalled", 880, 880);
        let (r, text) = run(&w, yes());
        r.unwrap();
        assert_eq!(tree(&w), before, "{at}: {text}");
    }
}

/// Picket installed anew over a data directory that a run cut short had yet to delete: both go.
#[test]
fn a_new_install_after_a_run_cut_short_can_be_removed_too() {
    let (w, before) = installed();
    w.sys.st.borrow_mut().crash_at = Some(("uninstall_data".into(), 1));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&w, yes()))).unwrap_err();
    w.sys.set_owner("/data/picket/var.uninstalled", 880, 880);
    assert!(w.exists("/data/picket/var.uninstalled/state.json"));
    w.write_edge_json(None);
    w.install("1.4.0", false).unwrap();
    write_mode(w.real("/data/picket/var/state.json"), "{}", 0o640);
    let (r, text) = run(&w, yes());
    r.unwrap();
    assert_eq!(tree(&w), before, "{text}");
}

#[test]
fn only_the_matching_flag_goes_on_without_unifi_or_an_access_point() {
    for (step, unifi) in [
        ("picket-edge cleanup-unifi", true),
        ("picket-edge remove-ap-guards", false),
    ] {
        let opts = |ignore_unifi_errors, ignore_ap_errors| UninstallOptions {
            ignore_unifi_errors,
            ignore_ap_errors,
            ..yes()
        };
        let (w, before) = installed();
        w.sys.fail(step, 2);
        let (r, _) = run(&w, opts(!unifi, unifi));
        let e = r.unwrap_err();
        assert!(e.contains("unfiltered") && e.contains("were kept"), "{e}");
        let (r, text) = run(&w, opts(unifi, !unifi));
        r.unwrap();
        assert!(text.contains("WARNING"), "{text}");
        assert_eq!(tree(&w), before);
    }
}

/// The bypass is all that keeps DNS working while a redirect to the stopped edge is loaded.
#[test]
fn the_bypass_stays_while_a_redirect_is_loaded_unless_told_otherwise() {
    let (w, before) = installed();
    w.sys.fail("picket-edge-helper wait-redirects-gone", 2);
    let unifi = UninstallOptions {
        ignore_unifi_errors: true,
        ignore_ap_errors: true,
        ..yes()
    };
    let (r, _) = run(&w, unifi);
    let e = r.unwrap_err();
    assert!(e.contains("run the same command again"), "{e}");
    assert!(!e.contains("--ignore-unifi-errors"), "{e}");
    assert_eq!(w.sys.state(HELPER), "active", "it holds the bypass");
    let calls = w.sys.calls();
    assert!(!calls.iter().any(|c| c.starts_with("picket-edge-helper remove")));

    let (r, text) = run(
        &w,
        UninstallOptions {
            ignore_redirects: true,
            ..yes()
        },
    );
    r.unwrap();
    assert!(text.contains("WARNING"), "{text}");
    assert_eq!(tree(&w), before);
}

#[test]
fn the_gateways_own_guard_keeps_the_account_it_exempts() {
    let (w, _) = installed();
    mkdir_mode(&w.root, "/data/picket-unifi-guard", 0o755);
    write_mode(
        w.real("/etc/systemd/system/picket-unifi-guard.service"),
        "g",
        0o644,
    );
    // Clients would be left with a resolver the guard blocks: nothing happens unasked.
    let before = tree(&w);
    let (r, _) = run(&w, yes());
    assert!(r.unwrap_err().contains("lose DNS"));
    assert_eq!((tree(&w), w.sys.calls().len()), (before, 0));
    let opts = UninstallOptions {
        ignore_gateway_guard: true,
        ..yes()
    };
    let (r, text) = run(&w, opts);
    r.unwrap();
    let db = |f: &str| std::fs::read_to_string(w.real(f)).unwrap();
    assert!(db("/etc/passwd").contains("picket:") && db("/etc/group").contains("picket:"));
    assert!(!db("/etc/passwd").contains("picket-helper"));
    assert!(w.exists("/data/picket-unifi-guard"));
    assert!(w.unit_text("picket-unifi-guard.service").is_some());
    assert!(
        text.contains("blocks what UniFi's own resolver forwards"),
        "{text}"
    );
    let (r, text) = run(&w, yes());
    r.unwrap();
    assert!(text.contains("nothing to remove"), "{text}");

    // The guard's own uninstall leaves its directory: that alone keeps nothing.
    let (w, _) = installed();
    mkdir_mode(&w.root, "/data/picket-unifi-guard", 0o755);
    run(&w, yes()).0.unwrap();
    assert!(
        !std::fs::read_to_string(w.real("/etc/passwd"))
            .unwrap()
            .contains("picket")
    );
    assert!(w.exists("/data/picket-unifi-guard"));
}

#[test]
fn a_linked_install_directory_or_a_missing_helper_stops_it_before_any_change() {
    let (w, _) = installed();
    std::fs::rename(w.real("/data/picket"), w.real("/data/other")).unwrap();
    std::os::unix::fs::symlink("other", w.real("/data/picket")).unwrap();
    let before = tree(&w);
    assert!(run(&w, yes()).0.unwrap_err().contains("is a link"));
    assert_eq!((tree(&w), w.sys.calls().len()), (before, 0));

    let (w, _) = installed();
    std::fs::remove_file(w.real("/etc/systemd/system/picket-edge-helper.service")).unwrap();
    let before = tree(&w);
    assert!(run(&w, yes()).0.unwrap_err().contains("missing or masked"));
    assert_eq!((tree(&w), w.sys.calls().len()), (before.clone(), 0));
    let (r, _) = run(&w, UninstallOptions::default());
    assert!(r.unwrap_err().contains("missing or masked"));
    assert_eq!(tree(&w), before);

    // Programs somebody other than root could have put there are never run.
    let (w, _) = installed();
    w.sys.set_owner("/data/picket/bin/1.4.0", 880, 880);
    let before = tree(&w);
    assert!(run(&w, yes()).0.unwrap_err().contains("not root"));
    assert_eq!(tree(&w), before);
    assert!(!w.sys.calls().iter().any(|c| c.starts_with("picket-edge")));
}

/// A run cut short in `bin/`: the programs are gone, `current` still names their version.
#[test]
fn programs_already_deleted_do_not_stop_the_next_run() {
    let (w, before) = installed();
    w.sys.st.borrow_mut().crash_at = Some(("uninstall_dirs".into(), 1));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&w, yes()))).unwrap_err();
    for b in ["picket-edge", "picket-edge-helper"] {
        std::fs::remove_file(w.real(format!("/data/picket/bin/1.4.0/{b}"))).unwrap();
    }
    run(&w, yes()).0.unwrap();
    assert_eq!(tree(&w), before);
}

#[test]
fn an_unmounted_ssd_stops_it_before_any_change() {
    let (w, _) = installed();
    let before = tree(&w);
    let mounts = crate::testing::DEFAULT_MOUNTINFO.lines().take(2);
    w.sys.st.borrow_mut().mountinfo = mounts.map(|l| format!("{l}\n")).collect();
    let (r, _) = run(&w, yes());
    assert!(r.unwrap_err().contains("--ssd-dir none"));
    assert_eq!(tree(&w), before);
    assert_eq!(w.sys.calls(), Vec::<String>::new());
}

#[test]
fn it_never_skips_unifi_and_the_access_points_because_the_data_is_missing() {
    let (w, _) = installed();
    std::fs::rename(w.real("/data/picket/var"), w.real("/data/away")).unwrap();
    let one = UninstallOptions {
        ignore_unifi_errors: true,
        ..yes()
    };
    for opts in [UninstallOptions::default(), yes(), one.clone()] {
        let (r, _) = run(&w, opts);
        assert!(r.unwrap_err().contains("can't be looked up"));
        assert!(w.unit_text(EDGE).is_some() && w.exists("/data/picket/bin/1.4.0"));
    }
    let both = UninstallOptions {
        ignore_ap_errors: true,
        ..one
    };
    run(&w, both).0.unwrap();
    assert!(w.unit_text(EDGE).is_none() && !w.exists("/data/picket"));
}

#[test]
fn links_mounts_and_foreign_directories_are_left_and_named() {
    // Another gateway's drive.
    let (w, _) = installed();
    std::fs::write(w.real("/volume1/.picket/.picket-ssd"), "0".repeat(32)).unwrap();
    let (r, text) = run(&w, yes());
    r.unwrap();
    assert!(w.exists("/volume1/.picket/spool/log"));
    assert!(text.contains("Left: /volume1/.picket"), "{text}");

    // A mount inside the data directory.
    let (w, _) = installed();
    w.sys.st.borrow_mut().mountinfo += "50 30 8:1 / /data/picket/var/bundles rw - ext4 /dev/sda1 rw\n";
    let (r, text) = run(&w, yes());
    r.unwrap();
    assert!(w.exists("/data/picket/var/state.json"));
    // Readable, so UniFi and the access points were cleaned from it.
    assert!(
        w.sys
            .calls()
            .iter()
            .any(|c| c.starts_with("picket-edge remove-ap-guards --yes"))
    );
    assert!(
        text.contains("Left: /data/picket/var: something is mounted"),
        "{text}"
    );

    // The data directory swapped for a link, and a file of somebody else's beside Picket's.
    let (w, _) = installed();
    std::fs::rename(w.real("/data/picket/var"), w.real("/data/elsewhere")).unwrap();
    std::os::unix::fs::symlink("../elsewhere", w.real("/data/picket/var")).unwrap();
    write_mode(w.real("/data/picket/notes"), "mine", 0o644);
    let (r, text) = run(&w, yes());
    r.unwrap();
    assert!(w.exists("/data/elsewhere/state.json") && w.exists("/data/picket/notes"));
    assert!(text.contains("Left: /data/picket,"), "{text}");

    // An account with Picket's name but not its IDs, a masked unit and a drop-in.
    let (w, _) = installed();
    let passwd = std::fs::read_to_string(w.real("/etc/passwd")).unwrap();
    std::fs::write(
        w.real("/etc/passwd"),
        passwd.replace("picket:x:880", "picket:x:1000"),
    )
    .unwrap();
    std::fs::remove_file(w.real("/etc/systemd/system/picket-edge-timesync.path")).unwrap();
    std::os::unix::fs::symlink(
        "/dev/null",
        w.real("/etc/systemd/system/picket-edge-timesync.path"),
    )
    .unwrap();
    mkdir_mode(&w.root, "/etc/systemd/system/picket-edge.service.d", 0o755);
    let (r, _) = run(&w, yes());
    r.unwrap();
    assert!(
        std::fs::read_to_string(w.real("/etc/passwd"))
            .unwrap()
            .contains("picket:x:1000")
    );
    assert!(w.exists("/etc/systemd/system/picket-edge.service.d"));
    assert!(w.exists("/etc/systemd/system/picket-edge-timesync.path"));
}
