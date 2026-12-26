//! The command line as the binary runs it (edge.md §15; edge-unifi.md §2, `units`).

use std::path::Path;

use super::mutating;
use crate::api::{Outcome, UnitsOutput};
use crate::cli;
use crate::release::BINARIES;
use crate::testing::World;
use crate::units::{self, UPDATE_SERVICE};
use crate::update::{self, Env};

fn run(w: &World, exe_dir: Option<&Path>, args: &[&str]) -> (u8, String) {
    let mut out = Vec::new();
    let code = cli::run(&w.root, &w.sys, exe_dir, args, &mut out);
    (code, String::from_utf8(out).unwrap())
}

#[test]
fn units_prints_what_install_writes_and_changes_nothing() {
    let w = World::new();
    w.write_edge_json(Some("/volume1/.picket"));
    let (code, out) = run(&w, None, &["units"]);
    assert_eq!(code, 0);
    let printed: UnitsOutput = serde_json::from_str(&out).unwrap();
    assert_eq!(printed.format, 1);
    assert!(w.sys.calls().is_empty(), "{:?}", w.sys.calls());
    assert!(!w.exists("/data/picket/bin"));
    // What an older updater's check accepts, and exactly what install writes.
    assert_eq!(units::parse_units_output(out.as_bytes()).unwrap(), printed.units);
    w.install("1.4.0", false).unwrap();
    for (name, text) in &printed.units {
        assert_eq!(w.unit_text(name).as_ref(), Some(text), "{name}");
    }
    assert!(printed.units[crate::units::EDGE].contains("ReadWritePaths=-/volume1\n"));
}

/// What the edge's own commands print may hold any name; the terminal gets no control character.
#[test]
fn uninstall_prints_no_control_characters() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    std::fs::write(w.real("/data/picket/var/state.json"), "{}").unwrap();
    w.sys.st.borrow_mut().run_stdout = "Büro\u{1b}[2J 東京\u{9b}1m\n".into();
    w.sys.st.borrow_mut().run_stderr = "Lager\r\u{7}\n".into();
    let (code, out) = run(&w, None, &["uninstall"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("  Büro\u{fffd}[2J 東京\u{fffd}1m\n"), "{out:?}");
    assert!(out.contains("  Lager\u{fffd}\u{fffd}\n"), "{out:?}");
    assert!(!out.contains(|c: char| c.is_control() && c != '\n'), "{out:?}");
}

/// `--data-dir` takes the place of `edge.json`'s `data_dir` in the units and in what the SSD is
/// checked against, even when the file's own isn't usable.
#[test]
fn units_for_another_data_dir_than_edge_jsons() {
    let w = World::new();
    w.write_edge_json(Some("/volume1/.picket"));
    let (_, want) = run(&w, None, &["units"]);
    let json = w.real("/data/picket/etc/edge.json");
    let text = std::fs::read_to_string(&json).unwrap();
    for other in ["/data/elsewhere", "/volume1/.picket/var", "/data/picket/bin"] {
        std::fs::write(&json, text.replace("/data/picket/var", other)).unwrap();
        let (code, out) = run(&w, None, &["units", "--data-dir", "/data/picket/var"]);
        assert_eq!((code, &out), (0, &want), "edge.json has {other}");
    }
    // The SSD may not overlap the directory given.
    std::fs::write(&json, &text).unwrap();
    for bad in ["/volume1/.picket/var", "/data/picket/bin", "relative"] {
        let (code, out) = run(&w, None, &["units", "--data-dir", bad]);
        assert_eq!((code, out.as_str()), (1, ""), "{bad}");
    }
}

#[test]
fn units_refuses_a_bad_edge_json() {
    let w = World::new();
    std::fs::write(w.real("/data/picket/etc/edge.json"), "{ nope").unwrap();
    let (code, out) = run(&w, None, &["units"]);
    assert_eq!((code, out.as_str()), (1, ""));
}

#[test]
fn bad_arguments_exit_2_and_change_nothing() {
    let w = World::new();
    for args in [
        &["bogus"][..],
        &["install", "extra"],
        &["units", "--force"],
        &["--force"],
    ] {
        assert_eq!(run(&w, None, args), (2, String::new()), "{args:?}");
    }
    assert!(w.sys.calls().is_empty());
    assert_eq!(
        run(&w, None, &["--version"]),
        (0, format!("picket-edge-update {}\n", crate::VERSION))
    );
    assert_eq!(run(&w, None, &["--help"]), (0, cli::USAGE.to_string()));
}

#[test]
fn install_takes_the_binaries_next_to_it() {
    let w = World::new();
    for b in BINARIES {
        w.write_src_binary(w.src_dir(), b, format!("#!{b} cli\n"));
    }
    let (code, out) = run(&w, Some(w.src_dir()), &["install"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(&format!("picket-edge {} installed", crate::VERSION)),
        "{out}"
    );
    assert_eq!(w.current().as_deref(), Some(crate::VERSION));
    for b in BINARIES {
        assert_eq!(
            std::fs::read_to_string(w.real(format!("/data/picket/bin/{}/{b}", crate::VERSION))).unwrap(),
            format!("#!{b} cli\n")
        );
    }
    let (code, out) = run(&w, Some(w.src_dir()), &["install"]);
    assert_eq!(code, 0);
    assert!(out.ends_with("(nothing to change)\n"), "{out}");
    // Without its own directory, install has nothing to copy.
    assert_eq!(run(&w, None, &["install"]).0, 1);
}

#[test]
fn update_needs_root_and_an_install() {
    let w = World::new();
    w.pending("1.5.0", None, false);
    // No install: nothing to lock or report into, and the error says what to do.
    assert_eq!(run(&w, None, &[]).0, 1);
    let e = update::run(&Env {
        root: &w.root,
        sys: &w.sys,
        data_dir: None,
    })
    .unwrap_err()
    .to_string();
    assert!(e.contains("picket-edge-update install"), "{e}");
    assert!(w.pending_path().exists());
    w.install("1.4.0", false).unwrap();
    w.sys.st.borrow_mut().is_root = false;
    w.sys.clear_calls();
    assert_eq!(run(&w, None, &[]).0, 1);
    assert!(w.result().is_none());
    assert!(w.pending_path().exists());
    assert!(mutating(&w.sys.calls()).is_empty());
}

/// With a custom `data_dir` and an `edge.json` the update can't read, the update still works in
/// the `data_dir` its path unit watches, because the unit passes it. Otherwise the run finds no
/// `pending.json`, writes no result, and the path unit starts it again and again (edge.md §14
/// Interrupted update; README §2 Bounded).
#[test]
fn the_update_service_passes_its_data_dir() {
    let w = World::new();
    std::fs::write(
        w.real("/data/picket/etc/edge.json"),
        format!(
            "{{\"data_dir\": \"/data/picket/edge\", \"release_keys\": [\"{}\"]}}\n",
            w.keys.pub_b64
        ),
    )
    .unwrap();
    w.sys.st.borrow_mut().data_dir = "/data/picket/edge".into();
    w.install("1.4.0", false).unwrap();
    assert!(
        w.unit_text(units::UPDATE_PATH)
            .unwrap()
            .contains("PathExists=/data/picket/edge/releases/pending.json\n")
    );
    std::fs::create_dir_all(w.real("/data/picket/edge/releases")).unwrap();
    let pending = w.real("/data/picket/edge/releases/pending.json");
    std::fs::write(&pending, r#"{"version": "1.5.0", "request_id": "req"}"#).unwrap();
    std::fs::write(w.real("/data/picket/etc/edge.json"), "{ corrupt").unwrap();

    let text = w.unit_text(UPDATE_SERVICE).unwrap();
    let exec = text.lines().find_map(|l| l.strip_prefix("ExecStart=")).unwrap();
    let args: Vec<&str> = exec.split_whitespace().skip(1).collect();
    w.sys.set_active(UPDATE_SERVICE, "activating");
    let (code, _) = run(&w, None, &args);
    w.sys.set_active(UPDATE_SERVICE, "inactive");
    assert_eq!(code, 0);
    // It found the request and ended it: the request has no signed manifest.
    let r = w.result().expect("a result");
    assert_eq!(
        (r.outcome, r.stage.as_deref(), r.request_id.as_deref()),
        (Outcome::Failed, Some("verify"), Some("req"))
    );
    assert!(!pending.exists());
}

/// A result the run couldn't write fails the service (exit 1), so the journal and
/// `systemctl status` show it, and `pending.json` stays for the next run (edge.md §14).
#[test]
fn an_unwritten_result_fails_the_service_and_keeps_the_request() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req"), false);
    std::fs::create_dir(w.real("/data/picket/bin/update-result.json")).unwrap();
    w.sys.set_active(UPDATE_SERVICE, "activating");
    let (code, _) = run(&w, None, &["--data-dir", "/data/picket/var"]);
    w.sys.set_active(UPDATE_SERVICE, "inactive");
    assert_eq!(code, 1);
    assert!(w.pending_path().exists());
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
}

#[test]
fn a_failed_request_removal_preserves_the_automatic_trial_result() {
    use std::os::unix::fs::PermissionsExt;

    let w = World::new();
    w.install("1.4.0", false).unwrap();
    w.release("1.5.0", None);
    w.pending("1.5.0", None, false);
    let args = ["--data-dir", "/data/picket/var"];
    w.sys.set_active(UPDATE_SERVICE, "activating");

    let pending = w.pending_path();
    let releases = pending.parent().unwrap();
    let original = releases.metadata().unwrap().permissions();
    let mut readonly = original.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(releases, readonly).unwrap();
    if std::fs::File::create(releases.join("probe")).is_ok() {
        // A privileged test runner can bypass directory permissions.
        std::fs::set_permissions(releases, original).unwrap();
        return;
    }
    let first = run(&w, None, &args).0;
    let result = w.result().unwrap();
    w.sys.clear_calls();
    let retry = run(&w, None, &args).0;
    std::fs::set_permissions(releases, original).unwrap();

    assert_eq!(result.outcome, Outcome::Ok);
    assert_eq!((first, retry), (1, 1));
    assert!(pending.exists() && w.snapshot_exists());
    assert_eq!(w.result().as_ref(), Some(&result));
    // A read failure cannot establish that the old request is gone either.
    let permissions = pending.metadata().unwrap().permissions();
    std::fs::set_permissions(&pending, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(run(&w, None, &args).0, 1);
    assert!(w.snapshot_exists());
    std::fs::set_permissions(&pending, permissions).unwrap();
    assert_eq!(run(&w, None, &args).0, 0);
    assert!(!pending.exists() && !w.snapshot_exists());
    assert_eq!(w.result(), Some(result));
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert!(mutating(&w.sys.calls()).is_empty());
}

#[test]
fn failed_recovery_reports_the_interrupted_run_once() {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    w.update_crashing("switched", 1);
    assert!(w.result().is_none());
    let snapshot: crate::snapshot::Manifest =
        serde_json::from_slice(&std::fs::read(w.real("/data/picket/bin/.units-prev/snapshot.json")).unwrap())
            .unwrap();

    // Another transfer is waiting when recovery fails twice.
    w.release("1.6.0", None);
    w.pending("1.6.0", Some("req-2"), false);
    let trigger = std::fs::read(w.pending_path()).unwrap();
    w.sys.fail("systemctl reenable picket-edge.service", 8);
    let args = ["--data-dir", "/data/picket/var"];
    assert_eq!(run(&w, None, &args).0, 1);
    let failed = w.result().expect("report failed recovery to the edge");
    assert_eq!(failed.result_id, snapshot.result_id);
    assert_eq!(failed.request_id.as_deref(), Some("req-1"));
    assert_eq!(failed.version, "1.5.0");
    assert_eq!(failed.outcome, Outcome::Failed);
    assert_eq!(failed.stage.as_deref(), Some(crate::api::stage::ROLLBACK));
    assert_eq!(run(&w, None, &args).0, 1);
    assert_eq!(w.result(), Some(failed));
    assert_eq!(std::fs::read(w.pending_path()).unwrap(), trigger);
    assert!(w.snapshot_exists());

    assert_eq!(run(&w, None, &args).0, 0);
    assert_eq!(w.result().unwrap().request_id.as_deref(), Some("req-2"));
    assert_eq!(w.current().as_deref(), Some("1.6.0"));
    assert!(!w.pending_path().exists() && !w.snapshot_exists());
}

#[test]
fn a_failed_edge_restart_keeps_the_boot_trigger_until_recovery() {
    check_restart_recovery(units::EDGE, "systemctl restart picket-edge.service");
}

#[test]
fn a_failed_helper_restart_keeps_the_boot_trigger_until_recovery() {
    check_restart_recovery(units::HELPER, "systemctl reenable picket-edge.service");
}

fn check_restart_recovery(unit: &str, next_failure: &str) {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    w.release("1.5.0", None);
    w.pending("1.5.0", (unit == units::HELPER).then_some("req-1"), false);
    let trigger = std::fs::read(w.pending_path()).unwrap();
    w.sys.clear_calls();
    w.sys.fail(&format!("systemctl restart {unit}"), 5); // switch, then four rollback attempts
    let args = ["--data-dir", "/data/picket/var"];
    w.sys.set_active(UPDATE_SERVICE, "activating");
    assert_eq!(run(&w, None, &args).0, 1);
    assert!(w.snapshot_exists());
    assert_eq!(std::fs::read(w.pending_path()).unwrap(), trigger);
    let failed = w.result().unwrap();
    assert_eq!(failed.stage.as_deref(), Some(crate::api::stage::ROLLBACK));
    if unit == units::HELPER {
        assert_eq!(failed.request_id.as_deref(), Some("req-1"));
        assert!(
            w.sys
                .calls()
                .iter()
                .any(|c| c == "systemctl restart picket-edge.service")
        );
        assert_eq!(w.sys.state(units::EDGE), "active");
    }

    // Repeated failures must leave the original result and trigger intact.
    w.sys.fail(next_failure, 4);
    assert_eq!(run(&w, None, &args).0, 1);
    assert_eq!(w.result().as_ref(), Some(&failed));
    assert!(w.snapshot_exists());
    assert_eq!(std::fs::read(w.pending_path()).unwrap(), trigger);

    // A reboot cancels the scheduled service retry. The path unit must
    // still find pending.json without waiting for another offer.
    w.sys.reboot();
    assert_eq!(w.sys.state(units::UPDATE_PATH), "active");
    assert!(w.pending_path().exists());
    w.sys.clear_calls();
    assert_eq!(run(&w, None, &args).0, 0);
    assert!(!w.snapshot_exists());
    assert!(!w.pending_path().exists());
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(w.result(), Some(failed));
    let calls = w.sys.calls();
    assert!(
        calls
            .iter()
            .any(|c| c == "systemctl restart picket-edge-helper.service")
    );
    assert!(calls.iter().any(|c| c == "systemctl restart picket-edge.service"));
    assert!(!calls.iter().any(|c| c.starts_with("units ")));
}

/// `install` runs only on a UniFi gateway, and touches nothing on any other host.
#[test]
fn install_refuses_a_host_that_is_no_unifi_gateway() {
    let w = World::new();
    std::fs::remove_dir_all(w.real("/data/udapi-config")).unwrap();
    let err = w.install("1.4.0", false).unwrap_err();
    assert!(err.to_string().contains("isn't a UniFi gateway"), "{err}");
    assert!(!w.exists("/data/picket/bin"));
}
