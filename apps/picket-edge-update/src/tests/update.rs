//! The update run (edge.md §14 steps 2–4, Lock, Interrupted update, Result).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use super::{after, mode, mutating};
use crate::accounts::PICKET_GID;
use crate::api::{Outcome, UpdateResult, stage};
use crate::fsx::Dir;
use crate::system::System;
use crate::testing::{Ready, World};
use crate::units::{ACCOUNTS, EDGE, HELPER, UPDATE_PATH, UPDATE_SERVICE};
use crate::update::RunEnd;

/// A test case's setup step.
type Setup = Box<dyn Fn(&World)>;

/// A UniFi gateway with 1.4.0 installed.
fn installed() -> World {
    let w = World::new();
    w.install("1.4.0", false).unwrap();
    w.sys.clear_calls();
    w
}

fn result(end: RunEnd) -> crate::api::UpdateResult {
    match end {
        RunEnd::Result(r) => r,
        other => panic!("expected a result, got {other:?}"),
    }
}

fn failed(w: &World, want: &str) -> crate::api::UpdateResult {
    let r = result(w.update());
    assert_eq!(r.outcome, Outcome::Failed, "{r:?}");
    assert_eq!(r.stage.as_deref(), Some(want), "{r:?}");
    assert_eq!(w.result().as_ref(), Some(&r));
    assert!(
        !w.pending_path().exists(),
        "pending.json is deleted when the run ends"
    );
    r
}

/// Nothing changed: bin/current, units, no new version directory, no unit touched.
fn assert_unchanged(w: &World, units_before: &BTreeMap<String, Option<String>>) {
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(w.version_dirs(), ["1.4.0"]);
    assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());
    assert!(!w.snapshot_exists());
    for (name, text) in units_before {
        assert_eq!(&w.unit_text(name), text, "{name}");
    }
}

fn unit_texts(w: &World) -> BTreeMap<String, Option<String>> {
    [ACCOUNTS, EDGE, HELPER, UPDATE_PATH, UPDATE_SERVICE]
        .iter()
        .map(|n| (n.to_string(), w.unit_text(n)))
        .collect()
}

#[test]
fn success() {
    let w = installed();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    let r = result(w.update());
    assert_eq!(r.outcome, Outcome::Ok);
    assert_eq!(r.stage, None);
    assert_eq!(r.version, "1.5.0");
    assert_eq!(r.request_id.as_deref(), Some("req-1"));
    assert_eq!(r.result_id.len(), 16);
    assert!(r.result_id.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(r.at.ends_with('Z') && r.at.contains('.'), "{}", r.at);
    assert_eq!(w.result().as_ref(), Some(&r));
    assert_eq!(w.sys.owner_of("/data/picket/bin/update-result.json"), (0, 880));
    assert_eq!(mode(&w.real("/data/picket/bin/update-result.json")), 0o640);

    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert_eq!(w.version_dirs(), ["1.4.0", "1.5.0"]);
    let edge = w.real("/data/picket/bin/1.5.0/picket-edge");
    assert_eq!(std::fs::read_to_string(&edge).unwrap(), "#!picket-edge 1.5.0\n");
    let published = edge.parent().unwrap();
    assert_eq!(mode(published), 0o755);
    for name in crate::release::BINARIES {
        assert_eq!(mode(&published.join(name)), 0o755);
    }
    assert!(!w.snapshot_exists());
    assert!(!w.pending_path().exists());
    assert!(
        w.sys
            .calls()
            .contains(&"units 1.5.0 --data-dir /data/picket/var".to_string())
    );
    // Unit files unchanged: the helper, then the edge.
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service"
        ]
    );
    w.assert_own_service_untouched();
    // Nothing under data_dir was written but by the edge.
    let releases: Vec<_> = std::fs::read_dir(w.real("/data/picket/var/releases"))
        .unwrap()
        .collect();
    assert!(releases.is_empty());
    assert!(!w.exists("/data/picket/bin/.incoming"));

    // The next update keeps only the current and previous versions.
    w.release("1.6.0", None);
    w.pending("1.6.0", None, false);
    assert_eq!(result(w.update()).outcome, Outcome::Ok);
    assert_eq!(w.version_dirs(), ["1.5.0", "1.6.0"]);
}

/// `data_dir` edited in `edge.json` without running `install` again: the new release is asked for
/// units for the directory this edge runs in, which the update service passes.
#[test]
fn an_update_keeps_the_data_dir_the_units_were_written_for() {
    let w = installed();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    let json = w.real("/data/picket/etc/edge.json");
    let edited = std::fs::read_to_string(&json)
        .unwrap()
        .replace("/data/picket/var", "/data/elsewhere");
    std::fs::write(&json, edited).unwrap();
    let end = crate::update::run(&crate::update::Env {
        root: &w.root,
        sys: &w.sys,
        data_dir: Some("/data/picket/var".into()),
    });
    assert_eq!(result(end.unwrap()).outcome, Outcome::Ok);
    let calls = w.sys.calls();
    assert!(
        calls.contains(&"units 1.5.0 --data-dir /data/picket/var".to_string()),
        "{calls:?}"
    );
}

#[test]
fn nothing_pending_does_nothing() {
    let w = installed();
    assert_eq!(w.update(), RunEnd::Nothing);
    assert!(w.result().is_none());
    assert!(mutating(&w.sys.calls()).is_empty());
}

#[test]
fn already_current_is_ok() {
    let w = installed();
    w.pending("1.4.0", Some("req-9"), false);
    let r = result(w.update());
    assert_eq!(
        (r.outcome, r.stage.as_deref(), r.version.as_str()),
        (Outcome::Ok, None, "1.4.0")
    );
    assert!(mutating(&w.sys.calls()).is_empty());
    assert!(!w.pending_path().exists());
}

#[test]
fn duplicate_request_id_changes_nothing() {
    let w = installed();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    let first = result(w.update());
    w.sys.clear_calls();
    w.release("1.6.0", None);
    w.pending("1.6.0", Some("req-1"), false);
    assert_eq!(w.update(), RunEnd::Duplicate);
    assert_eq!(w.result(), Some(first), "the existing result is left");
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert!(mutating(&w.sys.calls()).is_empty());
    assert!(!w.pending_path().exists());
    // A null request id is never a duplicate.
    w.pending("1.6.0", None, false);
    assert_eq!(result(w.update()).outcome, Outcome::Ok);
}

fn set_updates_enabled(w: &World, value: &str) {
    let json = w.real("/data/picket/etc/edge.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
    v["updates_enabled"] = serde_json::from_str(value).unwrap();
    std::fs::write(json, v.to_string()).unwrap();
}

/// The administrator's setting in `edge.json` holds here too, but only for new work the edge asks for.
#[test]
fn updates_enabled_false_refuses_an_update() {
    let w = installed();
    w.release("1.5.0", None);
    set_updates_enabled(&w, "false");
    w.pending("1.5.0", Some("req-1"), false);
    let r = failed(&w, stage::PENDING);
    assert_eq!(
        (r.version.as_str(), r.request_id.as_deref()),
        ("1.5.0", Some("req-1"))
    );
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert!(mutating(&w.sys.calls()).is_empty());
    assert_eq!(w.update(), RunEnd::Nothing, "the request is over");
    // The same request again is a duplicate, and the installed release needs no update.
    w.pending("1.5.0", Some("req-1"), false);
    assert_eq!(w.update(), RunEnd::Duplicate);
    w.pending("1.4.0", Some("req-2"), false);
    assert_eq!(result(w.update()).outcome, Outcome::Ok);

    // A mistake elsewhere in the file doesn't lift it.
    let odd = installed();
    odd.release("1.5.0", None);
    std::fs::write(
        odd.real("/data/picket/etc/edge.json"),
        r#"{"updates_enabled": false, "ssd_dir": 7}"#,
    )
    .unwrap();
    odd.pending("1.5.0", None, false);
    failed(&odd, stage::PENDING);

    for on in ["true", "null"] {
        let w = installed();
        w.release("1.5.0", None);
        set_updates_enabled(&w, on);
        w.pending("1.5.0", None, false);
        assert_eq!(result(w.update()).outcome, Outcome::Ok, "{on}");
    }
    // By hand it always may.
    set_updates_enabled(&w, "false");
    w.install("1.6.0", false).unwrap();
    assert_eq!(w.current().as_deref(), Some("1.6.0"));
}

/// An update cut short is still taken back.
#[test]
fn updates_enabled_false_leaves_the_recovery_alone() {
    let w = installed();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    w.update_crashing("switched", 1);
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    set_updates_enabled(&w, "false");
    let r = result(w.update());
    assert_eq!((r.outcome, r.version.as_str()), (Outcome::Failed, "1.5.0"));
    assert!(!w.snapshot_exists());
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
}

#[test]
fn long_or_odd_pending_fields_are_refused_in_few_words() {
    let parse = |v: serde_json::Value| crate::update::parse_pending_bytes(v.to_string().as_bytes());
    let version = |digits: usize| format!("1.{}.0", "1".repeat(digits - 4));
    parse(serde_json::json!({"version": version(64)})).unwrap();
    assert_eq!(
        parse(serde_json::json!({"version": version(65)})).unwrap_err(),
        "version longer than 64 bytes"
    );
    // serde quotes a value of the wrong type.
    let why = parse(serde_json::json!({"transfer_id": "é\u{9b}".repeat(5000)})).unwrap_err();
    assert!(why.len() <= 200 && !why.contains(char::is_control), "{why:?}");
    assert!(why.starts_with("invalid type: string"), "{why:?}");
}

/// Every field as long as a request may make it, and as many results as are kept.
#[test]
fn a_full_result_history_stays_readable() {
    let w = installed();
    for i in 0..20 {
        let id = format!("{i:02}{}", "\"".repeat(254));
        w.pending(&format!("1.5.0-{}.{}", "x".repeat(54), 100 + i), Some(&id), false);
        failed(&w, stage::VERIFY);
    }
    let kept = w.results();
    assert_eq!(kept.len(), crate::result::MAX_PREVIOUS_RESULTS + 1);
    assert!(
        kept.last()
            .unwrap()
            .request_id
            .as_ref()
            .unwrap()
            .starts_with("19")
    );
}

#[test]
fn superseded_unless_rollback() {
    let w = World::new();
    w.install("1.6.0", false).unwrap();
    w.sys.clear_calls();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("r"), false);
    let r = failed(&w, stage::SUPERSEDED);
    assert_eq!(r.version, "1.5.0");
    assert_eq!(w.current().as_deref(), Some("1.6.0"));
    assert!(mutating(&w.sys.calls()).is_empty());
    w.pending("1.5.0", Some("wrong-source"), true);
    let mut pending: crate::api::Pending =
        serde_json::from_slice(&std::fs::read(w.pending_path()).unwrap()).unwrap();
    pending.downgrade_from = Some("1.7.0".into());
    std::fs::write(w.pending_path(), serde_json::to_vec(&pending).unwrap()).unwrap();
    failed(&w, stage::SUPERSEDED);
    assert!(!w.exists("/data/picket/bin/.incoming"));
    // Explicit consent from this exact version allows the downgrade.
    w.pending("1.5.0", Some("r2"), true);
    let r = result(w.update());
    assert_eq!(r.outcome, Outcome::Ok, "{r:?}");
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert_eq!(w.version_dirs(), ["1.5.0", "1.6.0"]);
}

#[test]
fn builds_of_one_release_update_in_order() {
    let w = World::new();
    w.install("1.0.2-build.3", false).unwrap();
    assert_eq!(w.current().as_deref(), Some("1.0.2-build.3"));
    w.release("1.0.2-build.2", None);
    w.pending("1.0.2-build.2", Some("older"), false);
    failed(&w, stage::SUPERSEDED);
    for (version, kept) in [
        ("1.0.2-build.4", ["1.0.2-build.3", "1.0.2-build.4"]),
        ("1.0.2-build.10", ["1.0.2-build.10", "1.0.2-build.4"]),
        ("1.0.2", ["1.0.2", "1.0.2-build.10"]),
        ("1.0.3", ["1.0.2", "1.0.3"]),
    ] {
        w.release(version, None);
        w.pending(version, None, false);
        assert_eq!(result(w.update()).outcome, Outcome::Ok, "{version}");
        assert_eq!(w.current().as_deref(), Some(version));
        assert_eq!(w.version_dirs(), kept);
    }
    w.release("1.0.3-rc.1", None);
    w.pending("1.0.3-rc.1", Some("no consent"), false);
    failed(&w, stage::SUPERSEDED);
    w.pending("1.0.3-rc.1", Some("consent"), true);
    assert_eq!(result(w.update()).outcome, Outcome::Ok);
    assert_eq!(w.current().as_deref(), Some("1.0.3-rc.1"));
    assert!(w.install("1.0.3-beta", false).is_err());
    assert!(w.install("1.0.3-rc.1+build.3", false).is_err());
}

#[test]
fn untrusted_signatures_and_wrong_targets_never_run_units() {
    for field in ["manifest", "minisig", "blake3", "version", "arch"] {
        let w = installed();
        let before = unit_texts(&w);
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        let mut p: crate::api::Pending =
            serde_json::from_slice(&std::fs::read(w.pending_path()).unwrap()).unwrap();
        match field {
            "manifest" => p.manifest.push(' '),
            "minisig" => p.minisig.clear(),
            "blake3" => p.blake3 = "00".repeat(32),
            "version" => p.version = "2.0.0".into(),
            _ => w.sys.st.borrow_mut().arch = "aarch64".into(),
        }
        std::fs::write(w.pending_path(), serde_json::to_vec(&p).unwrap()).unwrap();
        failed(&w, stage::VERIFY);
        assert_unchanged(&w, &before);
        assert!(!w.sys.calls().iter().any(|c| c.starts_with("units ")));
        assert!(!w.exists("/data/picket/bin/.incoming"));
    }
}

#[test]
fn damaged_or_interrupted_payload_retries_the_same_request_without_rewriting_good_files() {
    use std::os::unix::fs::MetadataExt;
    for truncate in [true, false] {
        let w = installed();
        let before = unit_texts(&w);
        w.release("1.5.0", None);
        let files = w.sys.st.borrow().payloads.clone();
        let damage = |bytes: &mut Vec<u8>| {
            if truncate {
                bytes.clear();
            } else {
                bytes[0] ^= 1;
            }
        };
        damage(&mut w.sys.st.borrow_mut().payloads.values_mut().next().unwrap()[1]);
        w.pending("1.5.0", Some("req"), false);
        failed(&w, stage::STAGE);
        assert_unchanged(&w, &before);
        assert!(!w.sys.calls().iter().any(|c| c.starts_with("units ")));
        let first = std::fs::File::open(w.real("/data/picket/bin/.incoming/picket-edge")).unwrap();
        let inode = first.metadata().unwrap().ino();
        w.sys.reboot();
        w.sys.st.borrow_mut().payloads = files;
        // Transmitting the first executable a second time would fail.
        w.sys.st.borrow_mut().payloads.values_mut().next().unwrap()[0].clear();
        w.pending("1.5.0", Some("req"), false);
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
        assert_eq!(
            w.real("/data/picket/bin/1.5.0/picket-edge")
                .metadata()
                .unwrap()
                .ino(),
            inode
        );
        assert!(!w.exists("/data/picket/bin/.incoming"));
    }
}

#[test]
fn untrusted_settings_cannot_choose_the_release_key() {
    let cases: Vec<(&str, Setup)> = vec![
        (
            "edge.json not root-owned: the compiled-in key",
            Box::new(|w: &World| {
                w.release("1.5.0", None);
                w.sys.set_owner("/data/picket/etc/edge.json", 880, 880);
            }),
        ),
        (
            "edge.json writable by its group: the compiled-in key",
            Box::new(|w: &World| {
                use std::os::unix::fs::PermissionsExt;
                w.release("1.5.0", None);
                std::fs::set_permissions(
                    w.real("/data/picket/etc/edge.json"),
                    std::fs::Permissions::from_mode(0o660),
                )
                .unwrap();
            }),
        ),
        (
            "config directory owned by picket: the compiled-in key",
            Box::new(|w: &World| {
                w.release("1.5.0", None);
                w.sys.set_owner("/data/picket/etc", 880, 880);
            }),
        ),
    ];
    for (what, setup) in cases {
        let w = installed();
        let before = unit_texts(&w);
        setup(&w);
        w.sys
            .st
            .borrow_mut()
            .units_out
            .insert("1.5.0".into(), World::units_json(&w.units()));
        w.pending("1.5.0", Some("req"), false);
        let want = stage::VERIFY;
        let r = result(w.update());
        assert_eq!(r.outcome, Outcome::Failed, "{what}: {r:?}");
        assert_eq!(r.stage.as_deref(), Some(want), "{what}: {r:?}");
        assert!(!w.pending_path().exists(), "{what}: pending.json is deleted");
        assert_eq!(r.version, "1.5.0", "{what}");
        assert_eq!(r.request_id.as_deref(), Some("req"), "{what}");
        assert_unchanged(&w, &before);
        assert!(
            !w.sys.calls().iter().any(|c| c.starts_with("units ")),
            "{what}: ran units"
        );
    }
}

/// An `edge.json` that is there but can't be read may name the key of the release: the attempt ends
/// without a verdict on it, and an interrupted update is rolled back all the same. Only a missing file
/// means the defaults.
#[test]
fn an_unreadable_edge_json_ends_the_attempt_and_blocks_no_release() {
    let w = installed();
    let before = unit_texts(&w);
    w.release("1.5.0", None);
    let file = w.real("/data/picket/etc/edge.json");
    let kept = file.with_extension("kept");
    std::fs::rename(&file, &kept).unwrap();
    std::fs::create_dir(&file).unwrap();
    w.pending("1.5.0", Some("req-1"), false);
    let r = failed(&w, stage::STAGE);
    assert_eq!(r.request_id.as_deref(), Some("req-1"));
    assert!(!crate::api::blocks_reinstall(
        r.outcome,
        r.stage.as_deref(),
        &r.version
    ));
    assert_unchanged(&w, &before);

    std::fs::remove_dir(&file).unwrap();
    std::fs::rename(&kept, &file).unwrap();
    w.pending("1.5.0", Some("req-1"), false);
    let r = result(w.update());
    assert_eq!(r.outcome, Outcome::Ok, "{r:?}");
    assert_eq!(w.current().as_deref(), Some("1.5.0"));

    // Missing: the compiled-in key, which didn't sign this one.
    w.release("1.6.0", None);
    std::fs::remove_file(&file).unwrap();
    w.pending("1.6.0", Some("req-2"), false);
    failed(&w, stage::VERIFY);
}

#[test]
fn an_unreadable_edge_json_leaves_the_rollback_of_an_interrupted_update() {
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.sys.fail("systemctl reenable picket-edge.service", 4);
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    failed(&w, stage::ROLLBACK);
    assert!(w.snapshot_exists());
    w.sys.st.borrow_mut().ready = Ready::All;
    let file = w.real("/data/picket/etc/edge.json");
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    crate::update::run(&crate::update::Env {
        root: &w.root,
        sys: &w.sys,
        data_dir: None,
    })
    .unwrap();
    assert!(!w.snapshot_exists(), "rolled back");
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
}

/// A fault of the host while staging (here the staging directory can't be given to root, as on
/// a filesystem that turned read-only; a full disk fails the copy the same way) ends the run at
/// `stage`, not `verify`, and the same release installs once the fault is gone (#167).
#[test]
fn a_staging_fault_is_not_a_verification_failure_and_the_release_installs_later() {
    let w = installed();
    let before = unit_texts(&w);
    w.release("1.5.0", None);
    w.sys
        .st
        .borrow_mut()
        .fail_chown
        .insert("/data/picket/bin/.incoming".into());
    w.pending("1.5.0", Some("req-1"), false);
    let r = failed(&w, stage::STAGE);
    assert_eq!(r.version, "1.5.0");
    assert_eq!(r.request_id.as_deref(), Some("req-1"));
    assert_unchanged(&w, &before);
    // The fault passes; the edge hands the same release over again.
    w.sys.st.borrow_mut().fail_chown.clear();
    w.pending("1.5.0", Some("req-2"), false);
    let r = result(w.update());
    assert_eq!(r.outcome, Outcome::Ok, "{r:?}");
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
}

#[test]
fn a_snapshot_write_failure_retries_the_same_request_without_retransferring_files() {
    use std::os::unix::fs::MetadataExt;

    for point in ["snapshot-before-rename", "snapshot-written"] {
        let w = installed();
        let before = unit_texts(&w);
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        w.sys.st.borrow_mut().fail_checkpoint.insert(point.into());
        let r = failed(&w, stage::STAGE);
        let receipt = || w.sys.st.borrow_mut().sender.take().unwrap().join().unwrap();
        assert_eq!(receipt().unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(r.request_id.as_deref(), Some("req"));
        assert_eq!(r.version, "1.5.0");
        assert_unchanged(&w, &before);
        assert!(!w.exists("/data/picket/bin/.units-prev.tmp"));
        assert!(!w.exists("/data/picket/bin/.update-handoff.json"));
        let staged = std::fs::File::open(w.real("/data/picket/bin/.incoming/picket-edge")).unwrap();

        // The source approves this handoff again but has no payload bytes to send.
        w.sys.st.borrow_mut().fail_checkpoint.clear();
        for file in w.sys.st.borrow_mut().payloads.values_mut().next().unwrap() {
            file.clear();
        }
        w.pending("1.5.0", Some("req"), false);
        let r = result(w.update());
        assert_eq!(receipt().unwrap(), u8::MAX);
        assert_eq!(r.outcome, Outcome::Ok);
        assert_eq!(r.request_id.as_deref(), Some("req"));
        assert_eq!(w.current().as_deref(), Some("1.5.0"));
        let installed = w.real("/data/picket/bin/1.5.0/picket-edge");
        assert_eq!(
            staged.metadata().unwrap().ino(),
            installed.metadata().unwrap().ino()
        );
        assert!(!w.exists("/data/picket/bin/.incoming"));
    }
}

#[test]
fn missing_systemd_state_for_an_installed_unit_defers_the_switch() {
    for query in ["is-enabled", "is-active"] {
        let w = installed();
        let before = unit_texts(&w);
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        w.sys.fail(&format!("systemctl {query} {EDGE}"), 1);
        failed(&w, stage::STAGE);
        assert_unchanged(&w, &before);
        w.pending("1.5.0", Some("req"), false);
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
    }
}

#[test]
fn a_capture_failure_leaves_a_retained_downgrade_in_place() {
    let w = installed();
    w.release("1.5.0", None);
    w.pending("1.5.0", None, false);
    assert_eq!(result(w.update()).outcome, Outcome::Ok);
    w.sys.clear_calls();
    let before = unit_texts(&w);
    w.release("1.4.0", None);
    w.pending("1.4.0", Some("rollback"), true);
    // The installed unit exceeds the snapshot reader's size bound.
    let oversized = w.real("/etc/systemd/system/picket-edge-extra.service");
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    failed(&w, stage::STAGE);
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert_eq!(w.version_dirs(), ["1.4.0", "1.5.0"]);
    assert_eq!(unit_texts(&w), before);
    assert!(mutating(&w.sys.calls()).is_empty());
    assert!(!w.snapshot_exists());
    std::fs::remove_file(oversized).unwrap();
    w.pending("1.4.0", Some("rollback"), true);
    assert_eq!(result(w.update()).outcome, Outcome::Ok);
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
}

#[test]
fn invalid_pending_is_handled_once() {
    let cases: Vec<(&str, Setup)> = vec![
        (
            "not JSON",
            Box::new(|w: &World| std::fs::write(w.pending_path(), "{nope").unwrap()),
        ),
        (
            "a path in the version",
            Box::new(|w: &World| w.pending("../1.2.3", Some("x"), false)),
        ),
        (
            "a path after the release",
            Box::new(|w: &World| w.pending("1.5.0-a/../../b", Some("x"), false)),
        ),
        (
            "a short version",
            Box::new(|w: &World| w.pending("1.5", None, false)),
        ),
        (
            "a version that isn't a string",
            Box::new(|w: &World| std::fs::write(w.pending_path(), r#"{"version": 7}"#).unwrap()),
        ),
        (
            "a huge request id",
            Box::new(|w: &World| w.pending("1.5.0", Some(&"x".repeat(300)), false)),
        ),
        (
            // Issue #601: it would be logged as written, forging a line of the root updater.
            "a request id with a newline",
            Box::new(|w: &World| w.pending("1.5.0", Some("req-1\npicket-edge-update: forged"), false)),
        ),
        (
            "too large",
            Box::new(|w: &World| std::fs::write(w.pending_path(), vec![b' '; 525_000]).unwrap()),
        ),
        (
            "a directory",
            Box::new(|w: &World| {
                std::fs::create_dir_all(w.pending_path().join("sub")).unwrap();
                std::fs::write(w.pending_path().join("sub/f"), "x").unwrap();
            }),
        ),
        (
            "a symlink to a root file",
            Box::new(|w: &World| {
                std::os::unix::fs::symlink(w.real("/etc/passwd"), w.pending_path()).unwrap();
            }),
        ),
        (
            "a hard link",
            Box::new(|w: &World| {
                std::fs::write(w.real("/etc/other"), r#"{"version": "1.5.0"}"#).unwrap();
                std::fs::hard_link(w.real("/etc/other"), w.pending_path()).unwrap();
            }),
        ),
    ];
    for (what, setup) in cases {
        let w = installed();
        std::fs::create_dir_all(w.real("/data/picket/var/releases")).unwrap();
        setup(&w);
        let r = failed(&w, stage::PENDING);
        assert_eq!(r.version, "", "{what}");
        assert!(
            std::fs::symlink_metadata(w.pending_path()).is_err(),
            "{what}: still there"
        );
        assert!(w.real("/etc/passwd").exists());
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
        // No loop: the next run finds nothing.
        assert_eq!(w.update(), RunEnd::Nothing, "{what}");
    }
}

/// A well-formed `pending.json` with a bad version still has its request id: the result carries
/// it, so the edge's request ends (edge.md §14, Result).
#[test]
fn an_invalid_version_keeps_its_request_id() {
    let w = installed();
    w.pending("../../../etc", Some("r1"), false);
    let r = failed(&w, stage::PENDING);
    assert_eq!((r.version.as_str(), r.request_id.as_deref()), ("", Some("r1")));
    assert!(mutating(&w.sys.calls()).is_empty());
}

#[test]
fn pending_fifo_is_not_opened() {
    let w = installed();
    std::fs::create_dir_all(w.real("/data/picket/var/releases")).unwrap();
    // std can't make a FIFO; coreutils' mkfifo is everywhere the tests run, so its absence fails.
    let made = std::process::Command::new("mkfifo")
        .arg(w.pending_path())
        .status()
        .expect("mkfifo (coreutils) runs");
    assert!(made.success(), "mkfifo failed");
    failed(&w, stage::PENDING);
    assert!(std::fs::symlink_metadata(w.pending_path()).is_err());
}

#[test]
fn releases_symlink_is_removed_not_followed() {
    let w = installed();
    std::fs::create_dir_all(w.real("/elsewhere")).unwrap();
    std::fs::write(w.real("/elsewhere/pending.json"), r#"{"version": "1.5.0"}"#).unwrap();
    std::os::unix::fs::symlink(w.real("/elsewhere"), w.real("/data/picket/var/releases")).unwrap();
    let r = result(w.update());
    assert_eq!(r.stage.as_deref(), Some(stage::PENDING));
    assert!(std::fs::symlink_metadata(w.real("/data/picket/var/releases")).is_err());
    assert!(w.real("/elsewhere/pending.json").exists());
    assert_eq!(w.update(), RunEnd::Nothing);
}

#[test]
fn units_output_refused_changes_nothing() {
    let mut no_update_service = World::new().units();
    no_update_service.remove(UPDATE_SERVICE);
    let mut bad_name = World::new().units();
    bad_name.insert("../../etc/evil.service".into(), "[Unit]\n".into());
    let outputs: Vec<(&str, Option<Vec<u8>>)> = vec![
        ("format 2", Some(br#"{"format": 2, "units": {}}"#.to_vec())),
        (
            "without the update service",
            Some(World::units_json(&no_update_service)),
        ),
        ("a bad name", Some(World::units_json(&bad_name))),
        ("not JSON", Some(b"Usage: picket-edge-update ...".to_vec())),
        ("the command failed", None),
    ];
    for (what, out) in outputs {
        let w = installed();
        let before = unit_texts(&w);
        w.release("1.5.0", None);
        match out {
            Some(o) => {
                w.sys.st.borrow_mut().units_out.insert("1.5.0".into(), o);
            }
            None => {
                w.sys.st.borrow_mut().units_out.remove("1.5.0");
            }
        }
        w.pending("1.5.0", None, false);
        failed(&w, stage::UNITS);
        assert_unchanged(&w, &before);
        assert!(!w.exists("/etc/systemd/system/evil.service"), "{what}");
    }
}

#[test]
fn readiness_timeout_rolls_back() {
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req"), false);
    let start = w.sys.st.borrow().clock;
    let r = failed(&w, stage::READINESS);
    assert_eq!(r.version, "1.5.0");
    assert!(w.sys.st.borrow().clock - start >= crate::update::READY_WAIT);
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(
        w.version_dirs(),
        ["1.4.0"],
        "the failed version's new directory is removed"
    );
    assert!(!w.snapshot_exists());
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service",
            // Rollback: nothing added, files unchanged; reload, reenable, restart.
            "systemctl daemon-reload",
            "systemctl reenable picket-edge-helper.service",
            "systemctl reenable picket-edge-names.path",
            "systemctl reenable picket-edge-timesync.path",
            "systemctl reenable picket-edge-update.path",
            "systemctl reenable picket-edge.service",
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service",
            "systemctl restart picket-edge-accounts.service",
            "systemctl restart picket-edge-names.path",
            "systemctl restart picket-edge-timesync.path",
            "systemctl restart picket-edge-update.path",
        ]
    );
    let state = std::fs::read_to_string(w.real("/data/picket/var/state.json")).unwrap();
    assert!(state.contains("\"1.4.0\""), "{state}");
    w.assert_own_service_untouched();
}

/// #69: a new edge whose helper speaks another protocol refuses to run on every start (it never
/// binds its listeners or writes `ready_version`, systemd restarting it meanwhile). The updater's
/// readiness wait never sees the new version ready, and the rollback runs as for any other
/// readiness failure.
#[test]
fn an_edge_refusing_an_incompatible_helper_never_reads_ready_and_rolls_back() {
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::Incompatible(vec!["1.5.0".into()]);
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req"), false);
    let start = w.sys.st.borrow().clock;
    let r = failed(&w, stage::READINESS);
    assert_eq!(r.version, "1.5.0");
    assert!(w.sys.st.borrow().clock - start >= crate::update::READY_WAIT);
    assert!(
        w.sys.st.borrow().refused_starts >= 10,
        "systemd kept restarting the refusing edge during the wait"
    );
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(w.version_dirs(), ["1.4.0"]);
    let calls = mutating(&w.sys.calls());
    assert_eq!(
        calls[calls.len() - 12..],
        [
            "systemctl daemon-reload",
            "systemctl reenable picket-edge-helper.service",
            "systemctl reenable picket-edge-names.path",
            "systemctl reenable picket-edge-timesync.path",
            "systemctl reenable picket-edge-update.path",
            "systemctl reenable picket-edge.service",
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service",
            "systemctl restart picket-edge-accounts.service",
            "systemctl restart picket-edge-names.path",
            "systemctl restart picket-edge-timesync.path",
            "systemctl restart picket-edge-update.path",
        ],
        "the rollback path"
    );
    // The rolled-back edge says ready again.
    let state = std::fs::read_to_string(w.real("/data/picket/var/state.json")).unwrap();
    assert!(state.contains("\"ready_version\": \"1.4.0\""), "{state}");
    w.assert_own_service_untouched();
}

#[test]
fn stale_readiness_for_the_same_version_cannot_confirm_a_new_run() {
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::Silent;
    std::fs::write(
        w.real("/data/picket/var/.update-ready.json"),
        r#"{"ready_version":"1.5.0","result_id":"aaaaaaaaaaaaaaaa"}"#,
    )
    .unwrap();
    w.release("1.5.0", None);
    w.pending("1.5.0", None, false);
    failed(&w, stage::READINESS);
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
}

#[test]
fn readiness_link_is_not_followed() {
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::Silent;
    w.release("1.5.0", None);
    w.pending("1.5.0", None, false);
    // Predict this run's ID so that only the symlink makes the report invalid.
    let saved = w.sys.st.borrow().rand;
    let id = format!("{:016x}", w.sys.random_u64().unwrap());
    w.sys.st.borrow_mut().rand = saved;
    std::fs::write(
        w.real("/elsewhere.json"),
        serde_json::json!({"ready_version": "1.5.0","result_id":id}).to_string(),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        w.real("/elsewhere.json"),
        w.real("/data/picket/var/.update-ready.json"),
    )
    .unwrap();
    assert_eq!(failed(&w, stage::READINESS).result_id, id);
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
}

#[test]
fn failing_rollback_step_is_retried_then_kept_and_recovered_before_the_duplicate_check() {
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.sys.fail("systemctl reenable picket-edge.service", 4);
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    let first = failed(&w, stage::ROLLBACK);
    let reenables = w
        .sys
        .calls()
        .iter()
        .filter(|c| *c == "systemctl reenable picket-edge.service")
        .count();
    assert_eq!(reenables, 4, "one try and three retries");
    assert!(w.snapshot_exists(), "the snapshot is kept for the next run");
    // The rest of the rollback still ran.
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(w.sys.state(EDGE), "active");

    // A stop before pending.json was deleted: the same request comes back. The next run rolls
    // back from the snapshot first, then drops the duplicate, leaving the result.
    w.sys.clear_calls();
    w.pending("1.5.0", Some("req-1"), false);
    // Nor had it cleared the interruptions that the result settles.
    let count = w.real("/data/picket/bin/.update-interrupted.json");
    std::fs::write(&count, r#"{"version": "1.5.0", "runs": ["a", "b"]}"#).unwrap();
    assert_eq!(w.update(), RunEnd::Duplicate);
    assert!(!count.exists());
    let calls = w.sys.calls();
    assert!(
        calls.contains(&"systemctl reenable picket-edge.service".to_string()),
        "{calls:?}"
    );
    assert!(!calls.iter().any(|c| c.starts_with("units ")));
    assert!(!w.snapshot_exists());
    assert_eq!(w.result(), Some(first));
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(w.version_dirs(), ["1.4.0"]);
}

#[test]
fn kept_snapshot_is_recovered_then_the_update_starts_over() {
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.sys.fail("systemctl reenable picket-edge.service", 4);
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    let first = failed(&w, stage::ROLLBACK);
    w.sys.st.borrow_mut().ready = Ready::All;
    w.pending("1.5.0", Some("req-2"), false);
    let waiting = std::fs::read(w.pending_path()).unwrap();
    w.sys.fail("systemctl reenable picket-edge.service", 4);
    let recovery = crate::update::run(&crate::update::Env {
        root: &w.root,
        sys: &w.sys,
        data_dir: None,
    });
    assert!(recovery.is_err());
    assert_eq!(w.result(), Some(first));
    assert_eq!(std::fs::read(w.pending_path()).unwrap(), waiting);

    // Recovery restarts the edge that was going to send the next release.
    w.sys.clear_calls();
    let payloads = std::mem::take(&mut w.sys.st.borrow_mut().payloads);
    let lost = failed(&w, stage::STAGE);
    assert_eq!(lost.request_id.as_deref(), Some("req-2"));
    assert!(!w.snapshot_exists());
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert!(
        w.sys
            .calls()
            .iter()
            .any(|c| c == "systemctl restart picket-edge.service")
    );
    assert!(!w.sys.calls().iter().any(|c| c.starts_with("units ")));

    w.sys.st.borrow_mut().payloads = payloads;
    w.pending("1.5.0", Some("req-2"), false);
    let r = result(w.update());
    assert_eq!(r.outcome, Outcome::Ok, "{r:?}");
    assert_eq!(r.request_id.as_deref(), Some("req-2"));
    let calls = w.sys.calls();
    let recovered = calls
        .iter()
        .position(|c| c == "systemctl reenable picket-edge.service")
        .unwrap();
    let units = calls.iter().position(|c| c.starts_with("units 1.5.0")).unwrap();
    assert!(recovered < units, "recovery runs first: {calls:?}");
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
}

/// The fixture release: adds a timer and its service, removes a unit, edits the edge unit and
/// changes the path unit's [Install] section.
fn reshaped_units(w: &World) -> BTreeMap<String, String> {
    let mut u = w.units();
    u.insert(
        "picket-edge-stats.timer".into(),
        "[Timer]\nOnCalendar=hourly\n[Install]\nWantedBy=timers.target\n".into(),
    );
    u.insert(
        "picket-edge-stats.service".into(),
        "[Service]\nType=oneshot\nExecStart=/data/picket/bin/current/picket-edge stats\n".into(),
    );
    let edge = u[EDGE].replace("LimitNOFILE=65536", "LimitNOFILE=65536\nTimeoutStopSec=20");
    u.insert(EDGE.into(), edge);
    let path = u[UPDATE_PATH].replace("WantedBy=multi-user.target", "WantedBy=paths.target");
    u.insert(UPDATE_PATH.into(), path);
    u
}

fn with_old_timer(w: &World) {
    w.write_unit(
        "picket-edge-old.timer",
        "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n",
    );
    w.sys.systemctl(&["daemon-reload"]).unwrap();
    w.sys.systemctl(&["enable", "picket-edge-old.timer"]).unwrap();
    w.sys.systemctl(&["start", "picket-edge-old.timer"]).unwrap();
    w.sys.clear_calls();
}

#[test]
fn units_added_removed_edited_and_install_sections_changed() {
    let w = installed();
    with_old_timer(&w);
    let units = reshaped_units(&w);
    w.release("1.5.0", Some(units.clone()));
    w.pending("1.5.0", None, false);
    let r = result(w.update());
    assert_eq!(r.outcome, Outcome::Ok, "{r:?}");
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl disable --now picket-edge-old.timer",
            "systemctl daemon-reload",
            "systemctl daemon-reload",
            "systemctl enable picket-edge-stats.timer",
            "systemctl reenable picket-edge-update.path",
            "systemctl reenable picket-edge.service",
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service",
            "systemctl restart picket-edge-update.path",
            "systemctl start picket-edge-stats.timer",
        ]
    );
    for (name, text) in &units {
        assert_eq!(w.unit_text(name).as_ref(), Some(text), "{name}");
    }
    assert!(!w.exists("/etc/systemd/system/picket-edge-old.timer"));
    assert_eq!(
        w.sys.links(UPDATE_PATH).into_iter().collect::<Vec<_>>(),
        ["paths.target.wants/picket-edge-update.path"]
    );
    assert!(
        w.sys.links("picket-edge-stats.service").is_empty(),
        "no [Install]: left to its timer"
    );
    assert_eq!(w.sys.state("picket-edge-stats.timer"), "active");
    w.assert_own_service_untouched();
}

#[test]
fn update_preserves_picket_unifi_guard_units() {
    let w = installed();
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
        "[Timer]\nOnUnitActiveSec=10min\n[Install]\nWantedBy=timers.target\n",
    );
    w.write_unit(
        "picket-relay.service",
        "[Service]\nExecStart=/usr/bin/picket-relay\n[Install]\nWantedBy=multi-user.target\n",
    );
    w.write_unit("picket-accounts.service", "[Service]\nExecStart=/usr/bin/true\n");
    w.sys.systemctl(&["daemon-reload"]).unwrap();
    w.sys
        .systemctl(&["enable", "picket-unifi-guard.service"])
        .unwrap();
    w.sys.systemctl(&["start", "picket-unifi-guard.service"]).unwrap();
    w.sys
        .systemctl(&["enable", "picket-unifi-guard-check.timer"])
        .unwrap();
    w.sys
        .systemctl(&["start", "picket-unifi-guard-check.timer"])
        .unwrap();
    w.sys.systemctl(&["enable", "picket-relay.service"]).unwrap();
    w.sys.systemctl(&["start", "picket-relay.service"]).unwrap();
    w.sys.clear_calls();

    let units = reshaped_units(&w);
    w.release("1.5.0", Some(units));
    w.pending("1.5.0", None, false);
    let r = result(w.update());
    assert_eq!(r.outcome, Outcome::Ok, "{r:?}");

    assert!(w.exists("/etc/systemd/system/picket-unifi-guard.service"));
    assert!(w.exists("/etc/systemd/system/picket-unifi-guard-check.service"));
    assert!(w.exists("/etc/systemd/system/picket-unifi-guard-check.timer"));
    assert!(w.exists("/etc/systemd/system/picket-relay.service"));
    assert!(w.exists("/etc/systemd/system/picket-accounts.service"));
    assert_eq!(w.sys.state("picket-unifi-guard.service"), "active");
    assert_eq!(w.sys.state("picket-unifi-guard-check.timer"), "active");
    assert_eq!(w.sys.state("picket-relay.service"), "active");
    assert!(
        !w.sys.calls().iter().any(|c| c.contains("picket-unifi-guard")
            || c.contains("picket-relay")
            || c.contains("picket-accounts")),
        "edge update must never touch sibling picket-* units: {:?}",
        w.sys.calls()
    );
}

#[test]
fn rollback_restores_units_byte_for_byte() {
    let w = installed();
    with_old_timer(&w);
    let before = unit_texts(&w);
    let old_timer = w.unit_text("picket-edge-old.timer");
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.release("1.5.0", Some(reshaped_units(&w)));
    w.pending("1.5.0", None, false);
    failed(&w, stage::READINESS);
    for (name, text) in &before {
        assert_eq!(&w.unit_text(name), text, "{name}");
    }
    assert_eq!(w.unit_text("picket-edge-old.timer"), old_timer);
    assert!(!w.exists("/etc/systemd/system/picket-edge-stats.timer"));
    assert!(!w.exists("/etc/systemd/system/picket-edge-stats.service"));
    assert!(w.sys.links("picket-edge-stats.timer").is_empty());
    assert_eq!(w.sys.state("picket-edge-stats.timer"), "inactive");
    assert_eq!(
        w.sys.links(UPDATE_PATH).into_iter().collect::<Vec<_>>(),
        ["multi-user.target.wants/picket-edge-update.path"]
    );
    assert_eq!(
        w.sys
            .links("picket-edge-old.timer")
            .into_iter()
            .collect::<Vec<_>>(),
        ["timers.target.wants/picket-edge-old.timer"]
    );
    assert_eq!(
        w.sys.state("picket-edge-old.timer"),
        "active",
        "a retired, active unit starts again"
    );
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    w.assert_own_service_untouched();
}

#[test]
fn failed_release_with_a_requires_on_an_inactive_unit_after_a_reboot() {
    let w = installed();
    // An enabled, running unit the release drops, and an installed, inactive one.
    w.write_unit(
        "picket-edge-aux.service",
        "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
    );
    w.write_unit("picket-edge-idle.service", "[Service]\nExecStart=/bin/true\n");
    w.sys.systemctl(&["daemon-reload"]).unwrap();
    w.sys.systemctl(&["enable", "picket-edge-aux.service"]).unwrap();
    w.sys.systemctl(&["start", "picket-edge-aux.service"]).unwrap();
    let mut units = w.units();
    units.insert(
        "picket-edge-idle.service".into(),
        "[Service]\nExecStart=/bin/true\n".into(),
    );
    let edge = units[EDGE].replace("[Unit]\n", "[Unit]\nRequires=picket-edge-idle.service\n");
    units.insert(EDGE.into(), edge);
    let path = units[UPDATE_PATH].replace("WantedBy=multi-user.target", "WantedBy=paths.target");
    units.insert(UPDATE_PATH.into(), path);
    let before = unit_texts(&w);
    w.sys.clear_calls();
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.release("1.5.0", Some(units));
    w.pending("1.5.0", None, false);
    failed(&w, stage::READINESS);
    let calls = w.sys.calls();
    // The failed edge pulled the idle unit up; the rollback stops it after the reload.
    let rollback = after(&calls, "checkpoint switched");
    let reload = rollback
        .iter()
        .position(|c| c == "systemctl daemon-reload")
        .unwrap();
    let stop = rollback
        .iter()
        .position(|c| c == "systemctl stop picket-edge-idle.service")
        .unwrap();
    assert!(reload < stop, "{rollback:?}");
    assert_eq!(w.sys.state("picket-edge-idle.service"), "inactive");
    assert_eq!(w.sys.state("picket-edge-aux.service"), "active");
    assert_eq!(w.unit_text(EDGE), before[EDGE]);
    assert_eq!(
        w.sys.links(UPDATE_PATH).into_iter().collect::<Vec<_>>(),
        ["multi-user.target.wants/picket-edge-update.path"]
    );
    // Checked again after a reboot.
    w.sys.reboot();
    assert_eq!(w.sys.state("picket-edge-idle.service"), "inactive");
    assert_eq!(w.sys.state("picket-edge-aux.service"), "active");
    assert_eq!(w.sys.state(EDGE), "active");
    assert_eq!(w.sys.state(UPDATE_PATH), "active");
}

#[test]
fn rollback_removes_an_added_unit_even_when_stopping_it_fails() {
    let w = installed();
    let mut units = w.units();
    units.insert(
        "picket-edge-extra.service".into(),
        "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n".into(),
    );
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.sys.fail("systemctl stop picket-edge-extra.service", 100);
    w.release("1.5.0", Some(units));
    w.pending("1.5.0", None, false);
    failed(&w, stage::ROLLBACK);
    assert!(!w.exists("/etc/systemd/system/picket-edge-extra.service"));
    assert!(w.sys.links("picket-edge-extra.service").is_empty());
    assert!(w.snapshot_exists());
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
}

/// An added unit that isn't running gets no stop: a stop also stops the units that require it
/// (edge.md §14 step 4). It is still disabled and deleted.
#[test]
fn rollback_stops_an_added_unit_only_if_it_is_running() {
    let w = installed();
    let mut units = w.units();
    units.insert(
        "picket-edge-oneshot.service".into(),
        "[Service]\nType=oneshot\nExecStart=/bin/true\n".into(),
    );
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.release("1.5.0", Some(units));
    w.pending("1.5.0", None, false);
    failed(&w, stage::READINESS);
    let calls = w.sys.calls();
    let rollback = after(&calls, "checkpoint switched");
    assert!(
        !rollback
            .iter()
            .any(|c| c == "systemctl stop picket-edge-oneshot.service"),
        "{rollback:?}"
    );
    assert!(
        rollback
            .iter()
            .any(|c| c == "systemctl disable picket-edge-oneshot.service"),
        "{rollback:?}"
    );
    assert!(!w.exists("/etc/systemd/system/picket-edge-oneshot.service"));
    assert!(!w.snapshot_exists());
}

#[test]
fn a_unit_that_wont_stop_fails_at_units_and_rolls_back() {
    let w = installed();
    with_old_timer(&w);
    let before = unit_texts(&w);
    w.sys.fail("systemctl disable --now picket-edge-old.timer", 1);
    w.release("1.5.0", Some(reshaped_units(&w)));
    w.pending("1.5.0", None, false);
    failed(&w, stage::UNITS);
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(w.version_dirs(), ["1.4.0"]);
    for (name, text) in &before {
        assert_eq!(&w.unit_text(name), text, "{name}");
    }
    assert!(w.exists("/etc/systemd/system/picket-edge-old.timer"));
    assert!(!w.snapshot_exists());
}

#[test]
fn a_failed_daemon_reload_after_the_snapshot_rolls_back() {
    let w = installed();
    let before = unit_texts(&w);
    w.sys.fail("systemctl daemon-reload", 1);
    w.release("1.5.0", Some(reshaped_units(&w)));
    w.pending("1.5.0", None, false);
    failed(&w, stage::UNITS);
    for (name, text) in &before {
        assert_eq!(&w.unit_text(name), text, "{name}");
    }
    assert!(!w.exists("/etc/systemd/system/picket-edge-stats.timer"));
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
}

#[test]
fn both_update_units_change_and_its_own_service_is_never_restarted() {
    let w = installed();
    let mut units = w.units();
    let path = units[UPDATE_PATH].replace(
        "Description=Picket edge update trigger",
        "Description=Picket update trigger",
    );
    let svc = units[UPDATE_SERVICE].replace("Description=Picket edge updater", "Description=Picket updater");
    assert_ne!(svc, units[UPDATE_SERVICE]);
    units.insert(UPDATE_PATH.into(), path.clone());
    units.insert(UPDATE_SERVICE.into(), svc.clone());
    w.release("1.5.0", Some(units));
    w.pending("1.5.0", None, false);
    assert_eq!(result(w.update()).outcome, Outcome::Ok);
    assert_eq!(w.unit_text(UPDATE_PATH), Some(path));
    assert_eq!(
        w.unit_text(UPDATE_SERVICE),
        Some(svc),
        "written, applies from its next run"
    );
    assert_eq!(
        mutating(&w.sys.calls()),
        [
            "systemctl daemon-reload",
            "systemctl reenable picket-edge-update.path",
            "systemctl restart picket-edge-helper.service",
            "systemctl restart picket-edge.service",
            "systemctl restart picket-edge-update.path",
        ]
    );
    w.assert_own_service_untouched();
}

/// A failed release that changed both update units gets both back byte for byte, and the
/// updater's own service is never started, stopped or restarted (edge.md §14 step 3–4).
#[test]
fn a_failed_release_that_changes_both_update_units_restores_them() {
    let w = installed();
    let before = unit_texts(&w);
    let mut units = w.units();
    let path = units[UPDATE_PATH].replace(
        "Description=Picket edge update trigger",
        "Description=Picket update trigger",
    );
    let svc = units[UPDATE_SERVICE].replace("Description=Picket edge updater", "Description=Picket updater");
    assert_ne!(svc, units[UPDATE_SERVICE]);
    units.insert(UPDATE_PATH.into(), path);
    units.insert(UPDATE_SERVICE.into(), svc);
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.release("1.5.0", Some(units));
    w.pending("1.5.0", None, false);
    failed(&w, stage::READINESS);
    assert_eq!(w.unit_text(UPDATE_PATH), before[UPDATE_PATH]);
    assert_eq!(w.unit_text(UPDATE_SERVICE), before[UPDATE_SERVICE]);
    assert_eq!(w.sys.state(UPDATE_PATH), "active");
    assert_eq!(
        w.sys.links(UPDATE_PATH).into_iter().collect::<Vec<_>>(),
        ["multi-user.target.wants/picket-edge-update.path"]
    );
    w.assert_own_service_untouched();
}

/// A unit an admin disabled stays disabled when a release changes its file; it still restarts
/// if it is running (edge.md §14 step 3).
#[test]
fn a_unit_an_admin_disabled_stays_disabled_when_its_file_changes() {
    let w = installed();
    w.sys.systemctl(&["disable", UPDATE_PATH]).unwrap();
    assert_eq!(
        w.sys.state(UPDATE_PATH),
        "active",
        "disable alone doesn't stop it"
    );
    w.sys.clear_calls();
    let mut units = w.units();
    let path = units[UPDATE_PATH].replace(
        "Description=Picket edge update trigger",
        "Description=Picket update trigger",
    );
    units.insert(UPDATE_PATH.into(), path.clone());
    w.release("1.5.0", Some(units));
    w.pending("1.5.0", None, false);
    assert_eq!(result(w.update()).outcome, Outcome::Ok);
    assert_eq!(w.unit_text(UPDATE_PATH), Some(path));
    assert!(w.sys.links(UPDATE_PATH).is_empty());
    let calls = mutating(&w.sys.calls());
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("enable") && c.ends_with(UPDATE_PATH)),
        "{calls:?}"
    );
    assert!(
        calls.contains(&format!("systemctl restart {UPDATE_PATH}")),
        "{calls:?}"
    );
}

/// An update that finds the lock held waits, and goes ahead once the holder exits (the kernel
/// releases a dead holder's `flock`; edge.md §14, Lock).
#[test]
fn an_update_waits_for_the_lock_and_proceeds_once_the_holder_exits() {
    let w = installed();
    let holder = std::fs::File::open(w.real("/data/picket/bin/.lock")).unwrap();
    holder.lock().unwrap();
    w.sys.st.borrow_mut().release_on_sleep = Some(holder);
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req"), false);
    let start = w.sys.st.borrow().clock;
    let r = result(w.update());
    assert_eq!(r.outcome, Outcome::Ok, "{r:?}");
    let waited = w.sys.st.borrow().clock - start;
    assert!(!waited.is_zero() && waited < crate::lock::LOCK_WAIT, "{waited:?}");
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
}

#[test]
fn rollback_skips_a_masked_helper() {
    for runtime in [false, true] {
        let w = installed();
        if runtime {
            w.sys.st.borrow_mut().runtime_masked.insert(HELPER.into());
        } else {
            let path = w.real(format!("/etc/systemd/system/{HELPER}"));
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("/dev/null", path).unwrap();
        }
        w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        failed(&w, stage::READINESS);
        assert!(!w.snapshot_exists());
        assert!(!mutating(&w.sys.calls()).iter().any(|c| c.ends_with(HELPER)));
    }
}

#[test]
fn a_masked_unit_is_never_unmasked() {
    let w = installed();
    std::fs::remove_file(w.real("/etc/systemd/system/picket-edge-update.path")).unwrap();
    std::os::unix::fs::symlink("/dev/null", w.real("/etc/systemd/system/picket-edge-update.path")).unwrap();
    w.sys.clear_calls();
    w.release("1.5.0", Some(reshaped_units(&w)));
    w.pending("1.5.0", None, false);
    assert_eq!(result(w.update()).outcome, Outcome::Ok);
    assert_eq!(
        std::fs::read_link(w.real("/etc/systemd/system/picket-edge-update.path")).unwrap(),
        Path::new("/dev/null")
    );
    assert!(
        !mutating(&w.sys.calls()).iter().any(|c| c.ends_with(UPDATE_PATH)),
        "{:?}",
        w.sys.calls()
    );
}

#[test]
fn lock_contention_times_out() {
    let w = installed();
    let before = unit_texts(&w);
    let holder = std::fs::File::open(w.real("/data/picket/bin/.lock")).unwrap();
    holder.lock().unwrap();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req"), false);
    let start = w.sys.st.borrow().clock;
    let run = crate::update::run(&crate::update::Env {
        root: &w.root,
        sys: &w.sys,
        data_dir: None,
    });
    assert!(run.is_err());
    assert!(w.pending_path().exists());
    assert!(w.result().is_none());
    assert!(w.sys.st.borrow().clock - start >= crate::lock::LOCK_WAIT);
    assert_unchanged(&w, &before);
}

#[test]
fn a_lock_timeout_cannot_overwrite_the_result_of_a_live_trial() {
    let w = installed();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req"), false);
    w.update_crashing("result-written", 1);
    let original = w.result().unwrap();
    assert_eq!(original.outcome, Outcome::Ok);
    let holder = std::fs::File::open(w.real("/data/picket/bin/.lock")).unwrap();
    holder.lock().unwrap();

    let run = crate::update::run(&crate::update::Env {
        root: &w.root,
        sys: &w.sys,
        data_dir: None,
    });
    assert_eq!(w.result().as_ref(), Some(&original));
    assert!(w.pending_path().exists());
    assert!(run.is_err());
    drop(holder);
    assert_eq!(w.update(), RunEnd::Duplicate);
    assert_eq!(w.result(), Some(original));
}

#[test]
fn an_exited_candidate_cannot_confirm_during_the_restart_delay() {
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::ExitAfterReport;
    w.release("1.5.0", None);
    w.pending("1.5.0", None, false);
    failed(&w, stage::READINESS);
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(w.sys.state(EDGE), "active");
}

mod interrupted {
    use super::*;

    #[test]
    fn cut_off_just_after_retiring_a_unit() {
        let w = installed();
        with_old_timer(&w);
        w.release("1.5.0", Some(reshaped_units(&w)));
        w.pending("1.5.0", Some("req"), false);
        assert_eq!(w.update_crashing("retired-unit", 1), "retired-unit");
        assert!(w.snapshot_exists());
        assert!(
            w.pending_path().exists(),
            "pending.json survives, so the path unit runs again"
        );
        assert!(w.sys.links("picket-edge-old.timer").is_empty());
        assert_eq!(w.sys.state("picket-edge-old.timer"), "inactive");
        w.sys.clear_calls();
        let r = result(w.update());
        assert_eq!(r.outcome, Outcome::Ok, "{r:?}");
        let calls = w.sys.calls();
        let units = calls.iter().position(|c| c.starts_with("units 1.5.0")).unwrap();
        let recovery = &calls[..units];
        assert!(
            recovery.contains(&"systemctl reenable picket-edge-old.timer".to_string()),
            "{recovery:?}"
        );
        assert!(
            recovery.contains(&"systemctl restart picket-edge-old.timer".to_string()),
            "{recovery:?}"
        );
        assert!(
            !w.exists("/etc/systemd/system/picket-edge-old.timer"),
            "retired again by the new run"
        );
        assert_eq!(w.current().as_deref(), Some("1.5.0"));
    }

    #[test]
    fn cut_off_after_writing_the_units_then_a_reboot() {
        let w = installed();
        // An enabled unit the admin stopped: in another boot it counts as active.
        w.sys.systemctl(&["stop", UPDATE_PATH]).unwrap();
        let before = unit_texts(&w);
        w.release("1.5.0", Some(reshaped_units(&w)));
        w.pending("1.5.0", Some("req"), false);
        w.update_crashing("units-written", 1);
        w.sys.reboot();
        w.sys.clear_calls();
        w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
        let r = failed(&w, stage::READINESS);
        assert_eq!(r.request_id.as_deref(), Some("req"));
        let calls = w.sys.calls();
        let units = calls.iter().position(|c| c.starts_with("units 1.5.0")).unwrap();
        let recovery = &calls[..units];
        assert!(
            recovery.contains(&format!("systemctl restart {UPDATE_PATH}")),
            "{recovery:?}"
        );
        assert!(
            !recovery.contains(&format!("systemctl stop {UPDATE_PATH}")),
            "restarted, never stopped: {recovery:?}"
        );
        // Nothing is stopped: the units the update added never ran in this boot, so they are
        // only disabled and removed.
        assert!(
            !recovery.iter().any(|c| c.starts_with("systemctl stop")),
            "{recovery:?}"
        );
        for added in ["picket-edge-stats.service", "picket-edge-stats.timer"] {
            assert!(
                recovery.contains(&format!("systemctl disable {added}")),
                "{recovery:?}"
            );
            assert!(!w.exists(format!("/etc/systemd/system/{added}")));
        }
        for (name, text) in &before {
            assert_eq!(&w.unit_text(name), text, "{name}");
        }
    }

    /// In the boot the snapshot was taken in, a unit recorded as enabled but not active stays
    /// stopped: only another boot counts it as active (edge.md §14, Interrupted update).
    #[test]
    fn cut_off_and_recovered_in_the_same_boot_keeps_an_idle_unit_stopped() {
        let w = installed();
        w.sys.systemctl(&["stop", UPDATE_PATH]).unwrap();
        w.release("1.5.0", Some(reshaped_units(&w)));
        w.pending("1.5.0", Some("req"), false);
        w.update_crashing("units-written", 1);
        std::fs::remove_file(w.pending_path()).unwrap();
        w.sys.clear_calls();
        assert_eq!(w.update(), RunEnd::Nothing);
        let calls = mutating(&w.sys.calls());
        assert!(
            !calls
                .iter()
                .any(|c| c.ends_with(UPDATE_PATH) && !c.contains("enable")),
            "{calls:?}"
        );
        assert_eq!(w.sys.state(UPDATE_PATH), "inactive");
        assert_eq!(
            w.sys.links(UPDATE_PATH).into_iter().collect::<Vec<_>>(),
            ["multi-user.target.wants/picket-edge-update.path"]
        );
        assert!(!w.snapshot_exists());
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
    }

    #[test]
    fn cut_off_after_the_switch_needs_fresh_policy_but_no_more_payloads() {
        use std::os::unix::fs::MetadataExt;
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        w.update_crashing("switched", 1);
        let path = w.real("/data/picket/bin/1.5.0/picket-edge");
        let original = std::fs::File::open(&path).unwrap();
        w.sys.clear_calls();
        let mut files = std::mem::take(&mut w.sys.st.borrow_mut().payloads);
        // The source was free to activate another policy while the updater was down.
        failed(&w, stage::STAGE);
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
        assert!(!w.sys.calls().iter().any(|c| c.starts_with("units ")));
        assert!(w.exists("/data/picket/bin/.incoming"));

        // The next sender can approve the policy but cannot provide any binaries.
        for file in files.values_mut().next().unwrap() {
            file.clear();
        }
        w.sys.st.borrow_mut().payloads = files;
        w.pending("1.5.0", Some("req"), false);
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
        assert_eq!(original.metadata().unwrap().ino(), path.metadata().unwrap().ino());
    }

    /// Runs the pending update until the switch, then restarts the gateway.
    fn cut_off_after_the_switch(w: &World) {
        w.sys.st.borrow_mut().checkpoint_hits.clear();
        w.update_crashing("switched", 1);
        w.sys.reboot();
    }

    #[test]
    fn a_second_interruption_after_the_switch_blocks_the_release() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        cut_off_after_the_switch(&w);
        // The recovery that counts the first interruption goes straight on to a second attempt.
        cut_off_after_the_switch(&w);
        assert!(w.result().is_none(), "one interruption is no failure");
        w.sys.clear_calls();
        let r = failed(&w, stage::INTERRUPTED);
        assert_eq!(r.version, "1.5.0");
        assert!(crate::api::blocks_reinstall(
            r.outcome,
            r.stage.as_deref(),
            &r.version
        ));
        assert!(!w.sys.calls().iter().any(|c| c.starts_with("units ")));
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
        assert_eq!(w.version_dirs(), ["1.4.0"]);
        assert!(!w.exists("/data/picket/bin/.incoming"));
        assert!(!w.snapshot_exists());

        // Allowed again (core offered another release in between), it has its full allowance.
        w.pending("1.5.0", None, false);
        cut_off_after_the_switch(&w);
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
        assert_eq!(w.current().as_deref(), Some("1.5.0"));
    }

    #[test]
    fn a_crash_after_recording_the_block_keeps_that_result() {
        for request in [None, Some("req")] {
            let w = installed();
            w.release("1.5.0", None);
            w.pending("1.5.0", request, false);
            cut_off_after_the_switch(&w);
            cut_off_after_the_switch(&w);
            w.sys.st.borrow_mut().checkpoint_hits.clear();
            // The first snapshot delete is the recovery's, after the result.
            w.update_crashing("snapshot-delete", 1);
            let r = w.result().unwrap();
            assert_eq!(r.stage.as_deref(), Some(stage::INTERRUPTED));
            w.sys.reboot();
            w.update();
            assert_eq!(w.result(), Some(r));
            assert!(!w.pending_path().exists());
            assert!(!w.snapshot_exists());
            assert_eq!(w.current().as_deref(), Some("1.4.0"));
        }
    }

    /// The path of the interruptions, made unreadable.
    fn hide_interruptions(w: &World) -> std::path::PathBuf {
        let path = w.real("/data/picket/bin/.update-interrupted.json");
        set_mode(&path, 0o000);
        path
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    }

    #[test]
    fn interruptions_are_read_again_after_a_failed_read() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        cut_off_after_the_switch(&w);
        cut_off_after_the_switch(&w);
        let path = hide_interruptions(&w);
        w.sys.on_checkpoint("sleep", move |_| set_mode(&path, 0o600));
        failed(&w, stage::INTERRUPTED);
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
    }

    /// Runs `f` at the `n`th sleep from now.
    fn at_sleep(sys: &crate::testing::FakeSystem, n: u32, f: impl FnOnce() + 'static) {
        sys.on_checkpoint("sleep", move |sys| match n {
            0 | 1 => f(),
            _ => at_sleep(sys, n - 1, f),
        });
    }

    /// The interruption that recovery couldn't count before it went back is counted afterwards.
    #[test]
    fn an_interruption_is_counted_once_the_others_can_be_read_again() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        cut_off_after_the_switch(&w);
        cut_off_after_the_switch(&w);
        let path = hide_interruptions(&w);
        // After the three retries of the first count.
        at_sleep(&w.sys, 4, move || set_mode(&path, 0o600));
        failed(&w, stage::INTERRUPTED);
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
    }

    /// Whether the switch took place can't be told, so it may be one interruption too many.
    #[test]
    fn no_attempt_follows_an_interruption_while_current_cannot_be_read() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        cut_off_after_the_switch(&w);
        cut_off_after_the_switch(&w);
        hide_current(&w.sys.root);
        failed(&w, stage::STAGE);
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
    }

    /// They stay as they are. The previous release comes back, and none is tried without them.
    #[test]
    fn interruptions_that_cannot_be_read_stay_and_start_no_attempt() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        cut_off_after_the_switch(&w);
        let path = w.real("/data/picket/bin/.update-interrupted.json");
        let count = r#"{"version": "1.5.0", "runs": ["a", "b"]}"#;
        std::fs::write(&path, count).unwrap();
        hide_interruptions(&w);
        let r = failed(&w, stage::STAGE);
        assert_eq!(r.request_id.as_deref(), Some("req"));
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
        assert!(!w.snapshot_exists());

        set_mode(&path, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), count);
        w.pending("1.5.0", Some("req"), false);
        failed(&w, stage::INTERRUPTED);
    }

    #[test]
    fn a_block_that_cannot_be_written_is_recorded_without_another_rollback() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        cut_off_after_the_switch(&w);
        cut_off_after_the_switch(&w);
        let path = w.real("/data/picket/bin/update-result.json");
        std::fs::create_dir(&path).unwrap();
        match w.update() {
            RunEnd::Unrecorded(r) => assert_eq!(r.stage.as_deref(), Some(stage::INTERRUPTED)),
            other => panic!("{other:?}"),
        }
        assert!(w.pending_path().exists());
        std::fs::remove_dir(&path).unwrap();
        w.sys.clear_calls();
        let r = failed(&w, stage::INTERRUPTED);
        assert_eq!(r.request_id.as_deref(), Some("req"));
        assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());
    }

    #[test]
    fn a_blocked_release_can_be_installed_by_hand() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        cut_off_after_the_switch(&w);
        cut_off_after_the_switch(&w);
        let failure = failed(&w, stage::INTERRUPTED);
        w.sys.st.borrow_mut().clock += Duration::from_secs(1);
        w.install("1.5.0", false).unwrap();
        assert_eq!(w.current().as_deref(), Some("1.5.0"));
        let r = w.result().unwrap();
        assert_eq!((r.outcome, r.version.as_str()), (Outcome::Ok, "1.5.0"));
        assert!(r.at > failure.at, "core ignores a result that isn't later");

        // It also settles a single interruption.
        w.release("1.6.0", None);
        w.pending("1.6.0", None, false);
        cut_off_after_the_switch(&w);
        w.sys.st.borrow_mut().payloads.clear();
        failed(&w, stage::STAGE);
        w.install("1.6.0", false).unwrap();
        assert!(!w.exists("/data/picket/bin/.update-interrupted.json"));
    }

    /// An install by hand settles the last failed update, whatever it failed at, unless the release
    /// it installs is older than the one that failed.
    #[test]
    fn an_install_by_hand_settles_a_failed_update_of_no_newer_release() {
        for (failed, st, installs, settles) in [
            ("1.5.0", stage::INTERRUPTED, "1.5.0", true),
            ("1.5.0", stage::STAGE, "1.5.0", true),
            ("1.5.0", stage::READINESS, "1.6.0", true),
            ("1.5.0", stage::READINESS, "1.4.0", false),
            ("18446744073709551616.0.0", stage::VERIFY, "1.5.0", false),
            // The failure names no release.
            ("", stage::PENDING, "1.4.0", true),
        ] {
            let w = installed();
            let failure = UpdateResult {
                result_id: "0000000000000001".into(),
                request_id: Some("req".into()),
                outcome: Outcome::Failed,
                stage: Some(st.into()),
                version: failed.into(),
                ..Default::default()
            };
            let bin = Dir::open(&w.root, w.layout.bin_dir).unwrap();
            let file = crate::result::append(vec![], failure.clone());
            crate::result::write_file(&bin, &w.sys, &file, PICKET_GID).unwrap();

            w.install(installs, false).unwrap();
            let results = w.results();
            assert_eq!(results[0], failure, "it stays for an edge that hasn't read it");
            if !settles {
                assert_eq!(results.len(), 1, "{failed} {installs} {st}");
                continue;
            }
            let r = &results[1];
            assert_eq!((r.outcome, r.version.as_str()), (Outcome::Ok, installs));
            assert_eq!((&r.stage, &r.request_id, r.transfer_id), (&None, &None, None));
            assert_ne!(r.result_id, failure.result_id);

            let rep = w.install(installs, false).unwrap();
            assert!(rep.actions.is_empty(), "{:?}", rep.actions);
            assert_eq!(w.results(), results, "a second install records nothing");
        }
    }

    #[test]
    fn an_install_by_hand_records_nothing_without_a_failed_update() {
        let w = installed();
        w.install("1.5.0", false).unwrap();
        assert!(w.result().is_none());
        w.release("1.6.0", None);
        w.pending("1.6.0", Some("req"), false);
        let r = result(w.update());
        w.install("1.7.0", false).unwrap();
        assert_eq!(w.results(), [r]);
    }

    /// A failed read of the results isn't a missing file: nothing runs or is overwritten without them.
    #[test]
    fn results_that_cannot_be_read_end_the_run_and_stay() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        let done = result(w.update());
        w.pending("1.5.0", Some("req"), false);
        let path = w.real("/data/picket/bin/update-result.json");
        let mode = |mode| {
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap()
        };

        mode(0o000);
        let run = crate::update::run(&crate::update::Env {
            root: &w.root,
            sys: &w.sys,
            data_dir: None,
        });
        let e = run.err().unwrap();
        assert!(e.to_string().contains("denied"), "{e}");
        let rep = w.install("1.5.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains("can't read")),
            "{:?}",
            rep.warnings
        );

        mode(0o640);
        assert_eq!(w.results(), [done]);
        assert!(matches!(w.update(), RunEnd::Duplicate));
    }

    /// Only a finished install settles it. If that can't be recorded, the install stands and the
    /// operator is told; running it again records it.
    #[test]
    fn an_unfinished_or_unrecorded_install_leaves_the_failure() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        cut_off_after_the_switch(&w);
        cut_off_after_the_switch(&w);
        let failure = failed(&w, stage::INTERRUPTED);
        w.sys.fail("systemctl restart picket-edge.service", 1);
        assert!(w.install("1.5.0", false).is_err());
        assert_eq!(w.result().as_ref(), Some(&failure));

        let name = "/data/picket/bin/update-result.json";
        w.sys.st.borrow_mut().fail_chown.insert(name.into());
        let rep = w.install("1.5.0", false).unwrap();
        assert!(
            rep.warnings.iter().any(|x| x.contains(name)),
            "{:?}",
            rep.warnings
        );
        assert_eq!(w.result().as_ref(), Some(&failure));

        w.sys.st.borrow_mut().fail_chown.clear();
        w.install("1.5.0", false).unwrap();
        assert_eq!(w.result().unwrap().outcome, Outcome::Ok);
    }

    #[test]
    fn a_retryable_failure_between_two_interruptions_keeps_the_count() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        cut_off_after_the_switch(&w);
        let files = std::mem::take(&mut w.sys.st.borrow_mut().payloads);
        failed(&w, stage::STAGE);
        w.sys.st.borrow_mut().payloads = files;
        w.pending("1.5.0", Some("req"), false);
        cut_off_after_the_switch(&w);
        let r = failed(&w, stage::INTERRUPTED);
        assert_eq!(r.request_id.as_deref(), Some("req"));
    }

    #[test]
    fn a_good_attempt_or_another_release_clears_the_interruptions() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        cut_off_after_the_switch(&w);
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
        assert!(!w.exists("/data/picket/bin/.update-interrupted.json"));

        w.release("1.6.0", None);
        w.release("1.7.0", None);
        w.pending("1.6.0", None, false);
        cut_off_after_the_switch(&w);
        w.pending("1.7.0", None, false);
        cut_off_after_the_switch(&w);
        w.pending("1.6.0", None, false);
        cut_off_after_the_switch(&w);
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
        assert_eq!(w.current().as_deref(), Some("1.6.0"));
    }

    #[test]
    fn a_recovery_cut_short_counts_its_attempt_once() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        cut_off_after_the_switch(&w);
        // Cut off again after the count, while the previous release is being restored.
        w.update_crashing("snapshot-delete", 1);
        w.sys.reboot();
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
    }

    /// #2518: cut off while it restores the previous release after a failed readiness check, once
    /// `bin/current` points back: nothing else shows then that the switch took place.
    #[test]
    fn a_rollback_cut_short_counts_its_attempt() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
        let restart = format!("systemctl restart {EDGE}");
        // The attempt restarts the edge, then its rollback; the second run recovers first.
        for nth in [2, 3] {
            w.sys.st.borrow_mut().checkpoint_hits.clear();
            w.update_crashing(&restart, nth);
            assert_eq!(w.current().as_deref(), Some("1.4.0"));
            assert!(w.result().is_none());
            w.sys.reboot();
        }
        let r = failed(&w, stage::INTERRUPTED);
        assert_eq!(r.request_id.as_deref(), Some("req"));
    }

    #[test]
    fn an_interruption_before_the_switch_is_not_counted() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        for _ in 0..3 {
            w.update_crashing("units-written", 1);
            w.sys.reboot();
            w.sys.st.borrow_mut().checkpoint_hits.clear();
        }
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
    }

    #[test]
    fn cut_off_while_writing_the_snapshot() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        w.update_crashing("snapshot-before-rename", 1);
        assert!(w.exists("/data/picket/bin/.units-prev.tmp"));
        assert!(!w.snapshot_exists());
        w.sys.clear_calls();
        w.sys.st.borrow_mut().payloads.clear();
        let r = failed(&w, stage::STAGE);
        assert_eq!(r.request_id.as_deref(), Some("req"));
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
        assert!(!w.exists("/data/picket/bin/.units-prev.tmp"));
        assert!(mutating(&w.sys.calls()).is_empty());
        assert!(!w.sys.calls().iter().any(|c| c.starts_with("units ")));
    }

    #[test]
    fn interrupted_switch_returns_incomplete_release_to_staging() {
        use std::os::unix::fs::MetadataExt;
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        w.update_crashing("switched", 1);
        let edge = w.real("/data/picket/bin/1.5.0/picket-edge");
        let original = std::fs::File::open(&edge).unwrap();
        std::fs::remove_file(w.real("/data/picket/bin/1.5.0/picket-edge-helper")).unwrap();
        let mut payloads = std::mem::take(&mut w.sys.st.borrow_mut().payloads);
        failed(&w, stage::STAGE);
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
        assert_eq!(w.version_dirs(), ["1.4.0"]);
        assert_eq!(mode(&w.real("/data/picket/bin/.incoming")), 0o700);
        assert!(!w.snapshot_exists());

        // A sender returns. Only the missing helper needs to be transferred.
        let files = payloads.values_mut().next().unwrap();
        files[0].clear();
        files[2].clear();
        w.sys.st.borrow_mut().payloads = payloads;
        w.pending("1.5.0", Some("req"), false);
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
        assert_eq!(original.metadata().unwrap().ino(), edge.metadata().unwrap().ino());
        assert!(!w.exists("/data/picket/bin/.incoming"));
    }

    #[test]
    fn failed_snapshot_cleanup_after_restage_keeps_the_request_for_retry() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        w.update_crashing("switched", 1);
        for file in w.sys.st.borrow_mut().payloads.values_mut().next().unwrap() {
            file.clear();
        }
        w.sys
            .st
            .borrow_mut()
            .fail_checkpoint
            .insert("snapshot-delete".into());
        w.sys.clear_calls();
        let run = crate::update::run(&crate::update::Env {
            root: &w.root,
            sys: &w.sys,
            data_dir: None,
        });
        assert!(run.is_err(), "{run:?}");
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
        assert!(w.result().is_none());
        assert!(w.pending_path().exists());
        assert!(w.snapshot_exists());
        assert!(w.exists("/data/picket/bin/.incoming"));
        assert!(!w.sys.calls().iter().any(|c| c.starts_with("units ")));

        w.sys.st.borrow_mut().fail_checkpoint.clear();
        let r = result(w.update());
        assert_eq!(r.outcome, Outcome::Ok);
        assert_eq!(r.request_id.as_deref(), Some("req"));
        assert_eq!(w.current().as_deref(), Some("1.5.0"));
        assert!(!w.snapshot_exists());
        assert!(!w.pending_path().exists());
    }

    #[test]
    fn interrupted_handoff_rechecks_local_files_before_running_units() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        w.update_crashing("snapshot-before-rename", 1);
        w.sys.clear_calls();
        for file in w.sys.st.borrow_mut().payloads.values_mut().next().unwrap() {
            file.clear();
        }
        std::fs::remove_file(w.real("/data/picket/bin/1.5.0/picket-edge-helper")).unwrap();
        failed(&w, stage::STAGE);
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
        assert!(!w.sys.calls().iter().any(|c| c.starts_with("units ")));
    }

    #[test]
    fn a_failed_snapshot_delete_after_success_never_rolls_back() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        w.sys
            .st
            .borrow_mut()
            .fail_checkpoint
            .insert("snapshot-delete".into());
        let r = result(w.update());
        assert_eq!(r.outcome, Outcome::Ok);
        assert!(w.snapshot_exists());
        w.sys.st.borrow_mut().fail_checkpoint.clear();
        w.sys.clear_calls();
        assert_eq!(w.update(), RunEnd::Nothing);
        assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());
        assert!(!w.snapshot_exists());
        assert_eq!(w.current().as_deref(), Some("1.5.0"));
        assert_eq!(w.result(), Some(r));
    }

    #[test]
    fn a_finished_snapshot_cannot_consume_a_new_automatic_attempt_at_the_same_version() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
        w.sys
            .st
            .borrow_mut()
            .fail_checkpoint
            .insert("snapshot-delete".into());
        let first = failed(&w, stage::READINESS);
        assert!(w.snapshot_exists());
        assert_eq!(w.current().as_deref(), Some("1.4.0"));

        // Core has since offered a different release and then offered 1.5.0 again.
        w.sys.st.borrow_mut().fail_checkpoint.clear();
        w.sys.st.borrow_mut().ready = Ready::All;
        w.pending("1.5.0", None, false);
        let retry = result(w.update());
        assert_eq!(retry.outcome, Outcome::Ok);
        assert_ne!(retry.result_id, first.result_id);
        assert!(retry.request_id.is_none());
        assert_eq!(w.current().as_deref(), Some("1.5.0"));
        assert!(!w.pending_path().exists());
        assert!(!w.snapshot_exists());
    }

    #[test]
    fn cut_off_between_the_result_and_the_snapshot_delete() {
        let w = installed();
        w.release("1.5.0", None);
        // An automatic update has no request ID to deduplicate after a crash.
        w.pending("1.5.0", None, false);
        w.update_crashing("result-written", 1);
        let r = w.result().unwrap();
        assert_eq!(r.outcome, Outcome::Ok);
        assert!(w.snapshot_exists());
        w.sys.clear_calls();
        assert_eq!(w.update(), RunEnd::Duplicate);
        assert!(!w.pending_path().exists());
        assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());
        assert_eq!(w.current().as_deref(), Some("1.5.0"));
        assert_eq!(w.result(), Some(r));
    }

    /// Puts something that `readlink` fails on in place of `bin/current`.
    fn hide_current(root: &Path) {
        let current = root.join("data/picket/bin/current");
        std::fs::rename(&current, current.with_extension("kept")).unwrap();
        std::fs::write(&current, "").unwrap();
    }

    fn show_current(root: &Path) {
        let current = root.join("data/picket/bin/current");
        std::fs::rename(current.with_extension("kept"), &current).unwrap();
    }

    #[test]
    fn a_finished_update_keeps_its_release_while_current_cannot_be_read() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        w.update_crashing("result-written", 1);
        hide_current(&w.sys.root);
        assert_eq!(w.update(), RunEnd::Duplicate);
        assert!(!w.snapshot_exists());
        assert_eq!(w.version_dirs(), ["1.4.0", "1.5.0"]);
    }

    #[test]
    fn a_rollback_deletes_no_release_while_current_cannot_be_read() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", None, false);
        w.update_crashing("switched", 1);
        std::fs::remove_file(w.pending_path()).unwrap();
        w.sys
            .on_checkpoint("snapshot-delete", |sys| hide_current(&sys.root));
        assert_eq!(w.update(), RunEnd::Nothing);
        assert!(!w.snapshot_exists());
        assert_eq!(w.version_dirs(), ["1.4.0", "1.5.0"]);
    }

    /// Without `bin/current` a new update has no release to go back to, and would delete the one that runs.
    #[test]
    fn no_update_starts_while_current_cannot_be_read() {
        let w = installed();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        hide_current(&w.sys.root);
        let r = failed(&w, stage::STAGE);
        assert_eq!(r.request_id.as_deref(), Some("req"));
        assert_eq!(w.version_dirs(), ["1.4.0"]);

        // One failed read is no reason to give up.
        w.pending("1.5.0", Some("req"), false);
        w.sys.on_checkpoint("sleep", |sys| show_current(&sys.root));
        assert_eq!(result(w.update()).outcome, Outcome::Ok);
        assert_eq!(w.current().as_deref(), Some("1.5.0"));
        assert_eq!(w.version_dirs(), ["1.4.0", "1.5.0"]);
    }

    /// Nor does it without a `bin/current` that names a release the way Picket writes it, as with a link
    /// made by hand: a release that doesn't get ready would stay.
    #[test]
    fn no_update_starts_without_a_release_to_go_back_to() {
        for link in [None, Some("./1.4.0"), Some("../bin/1.4.0")] {
            let w = installed();
            w.release("1.5.0", None);
            w.pending("1.5.0", Some("req"), false);
            w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
            let units = w.units();
            let current = w.real("/data/picket/bin/current");
            std::fs::remove_file(&current).unwrap();
            if let Some(link) = link {
                std::os::unix::fs::symlink(link, &current).unwrap();
            }
            let r = failed(&w, stage::STAGE);
            assert_eq!(r.request_id.as_deref(), Some("req"), "{link:?}");
            let now = std::fs::read_link(&current).ok();
            assert_eq!(now.as_deref(), link.map(Path::new));
            assert_eq!(w.version_dirs(), ["1.4.0"], "{link:?}");
            assert!(!w.exists("/data/picket/bin/.incoming") && !w.snapshot_exists());
            assert_eq!(w.units(), units);
            assert!(mutating(&w.sys.calls()).is_empty(), "{:?}", w.sys.calls());

            // What the message asks for.
            w.install("1.4.0", false).unwrap();
            w.sys.st.borrow_mut().ready = Ready::All;
            w.pending("1.5.0", Some("req"), false);
            assert_eq!(result(w.update()).outcome, Outcome::Ok, "{link:?}");
        }
    }

    /// Both forms of the link that count.
    #[test]
    fn an_update_goes_back_to_what_a_bare_or_an_absolute_link_names() {
        for link in ["1.4.0", "/data/picket/bin/1.4.0"] {
            let w = installed();
            w.release("1.5.0", None);
            w.pending("1.5.0", None, false);
            w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
            let current = w.real("/data/picket/bin/current");
            std::fs::remove_file(&current).unwrap();
            std::os::unix::fs::symlink(link, &current).unwrap();
            failed(&w, stage::READINESS);
            assert_eq!(w.current().as_deref(), Some("1.4.0"), "{link}");
        }
    }

    #[test]
    fn an_unreadable_snapshot_fails_at_rollback() {
        let w = installed();
        std::fs::create_dir_all(w.real("/data/picket/bin/.units-prev")).unwrap();
        std::fs::write(w.real("/data/picket/bin/.units-prev/snapshot.json"), "{").unwrap();
        w.release("1.5.0", None);
        w.pending("1.5.0", Some("req"), false);
        let r = failed(&w, stage::ROLLBACK);
        assert_eq!(r.request_id.as_deref(), Some("req"));
        assert!(w.snapshot_exists(), "kept for install to clear");
        assert_eq!(w.current().as_deref(), Some("1.4.0"));
    }
}

#[test]
fn pending_replaced_during_the_run_is_left_for_the_next_run() {
    let w = installed();
    w.release("1.5.0", None);
    w.release("1.6.0", None);
    w.pending("1.6.0", Some("req-2"), false);
    let replacement = std::fs::read_to_string(w.pending_path()).unwrap();
    w.pending("1.5.0", Some("req-1"), false);
    w.sys.st.borrow_mut().replace_pending_at = Some(("snapshot-written".into(), replacement));
    let r = result(w.update());
    assert_eq!((r.outcome, r.version.as_str()), (Outcome::Ok, "1.5.0"));
    assert!(w.pending_path().exists(), "the edge's new request survives");
    let r = result(w.update());
    assert_eq!(
        (r.outcome, r.version.as_str(), r.request_id.as_deref()),
        (Outcome::Ok, "1.6.0", Some("req-2"))
    );
    assert!(!w.pending_path().exists());
}

#[test]
fn temporary_files_are_deleted_at_start() {
    let w = installed();
    std::fs::write(w.real("/data/picket/bin/.update-result.json.tmp-00ab"), "x").unwrap();
    std::os::unix::fs::symlink("1.4.0", w.real("/data/picket/bin/.current.tmp-00cd")).unwrap();
    std::fs::create_dir_all(w.real("/data/picket/bin/.update.sock")).unwrap();
    std::fs::create_dir_all(w.real("/data/picket/bin/.units-prev.trash-0001/units")).unwrap();
    std::fs::write(w.real("/etc/systemd/system/.picket-edge.service.tmp-00ef"), "x").unwrap();
    std::fs::write(w.real("/etc/systemd/system/.other.tmp-1"), "x").unwrap();
    assert_eq!(w.update(), RunEnd::Nothing);
    for gone in [
        "/data/picket/bin/.update-result.json.tmp-00ab",
        "/data/picket/bin/.current.tmp-00cd",
        "/data/picket/bin/.update.sock",
        "/data/picket/bin/.units-prev.trash-0001",
        "/etc/systemd/system/.picket-edge.service.tmp-00ef",
    ] {
        assert!(!w.exists(gone), "{gone}");
    }
    assert!(w.exists("/etc/systemd/system/.other.tmp-1"), "not ours");
    assert!(w.exists("/data/picket/bin/.lock"));
}

#[test]
fn an_invalid_edge_json_falls_back_to_the_defaults() {
    let w = installed();
    w.release("1.5.0", None);
    w.pending("1.5.0", None, false);
    std::fs::write(w.real("/data/picket/etc/edge.json"), "{ not json").unwrap();
    // The default data_dir still finds pending.json; the compiled-in key doesn't verify.
    failed(&w, stage::VERIFY);
}

/// A result the run can't write (here a directory where it goes) doesn't end the request: the run
/// keeps `pending.json`, so a later run records the outcome once the write works (edge.md §14
/// Interrupted update and Result; README §2 Restarts).
#[test]
fn a_result_that_cannot_be_written_keeps_the_request() {
    let result_path = |w: &World| w.real("/data/picket/bin/update-result.json");

    // After a completed rollback: the next run tries the update again, as after a power cut.
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    std::fs::create_dir(result_path(&w)).unwrap();
    match w.update() {
        RunEnd::Unrecorded(r) => assert_eq!(r.stage.as_deref(), Some(stage::READINESS), "{r:?}"),
        other => panic!("{other:?}"),
    }
    let writes = w
        .sys
        .calls()
        .iter()
        .filter(|c| c.starts_with("chown /data/picket/bin/update-result.json"))
        .count();
    assert_eq!(writes, 4, "one try and three retries");
    assert!(w.pending_path().exists(), "the request is kept");
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert!(!w.snapshot_exists(), "the rollback completed");
    std::fs::remove_dir(result_path(&w)).unwrap();
    let r = failed(&w, stage::READINESS);
    assert_eq!(r.request_id.as_deref(), Some("req-1"));

    // Without a durable result the candidate is still waiting for confirmation.
    let w = installed();
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-2"), false);
    std::fs::create_dir(result_path(&w)).unwrap();
    match w.update() {
        RunEnd::Unrecorded(r) => assert_eq!(r.outcome, Outcome::Ok, "{r:?}"),
        other => panic!("{other:?}"),
    }
    assert!(w.pending_path().exists(), "the request is kept");
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert!(w.snapshot_exists(), "the interrupted trial can be recovered");
    std::fs::remove_dir(result_path(&w)).unwrap();
    w.sys.clear_calls();
    let r = result(w.update());
    assert_eq!(
        (r.outcome, r.version.as_str(), r.request_id.as_deref()),
        (Outcome::Ok, "1.5.0", Some("req-2"))
    );
    assert!(!w.snapshot_exists());
    assert_eq!(w.current().as_deref(), Some("1.5.0"));
    assert!(!w.pending_path().exists());
}

/// A failed update whose restarts are slow and keep failing still ends with its result: every
/// step inside the run has its own bound, and systemd mustn't kill the run first, or the
/// rollback is cut short with no `rollback` result and the next run meets the same limit
/// (edge.md §14 step 4 and Result).
#[test]
fn a_slow_failing_run_is_not_cut_short_by_systemd() {
    let w = installed();
    // systemd's default 90 s stop plus 90 s start for every job.
    w.sys.st.borrow_mut().job_cost = std::time::Duration::from_secs(180);
    w.sys.fail("systemctl restart picket-edge-helper.service", 100);
    w.sys.fail("systemctl restart picket-edge.service", 100);
    w.release("1.5.0", None);
    w.pending("1.5.0", None, false);
    let start = w.sys.st.borrow().clock;
    let RunEnd::RestorePending(r) = w.update() else {
        panic!("systemd must retry the failed edge restart");
    };
    assert_eq!(r.stage.as_deref(), Some(stage::ROLLBACK));
    assert_eq!(w.result(), Some(r));
    assert!(w.pending_path().exists());
    let took = w.sys.st.borrow().clock - start;
    assert!(took > std::time::Duration::from_secs(30 * 60), "{took:?}");
    let unit = w.unit_text(UPDATE_SERVICE).unwrap();
    let timeouts: Vec<&str> = unit
        .lines()
        .filter_map(|l| {
            l.strip_prefix("TimeoutStartSec=")
                .or_else(|| l.strip_prefix("TimeoutSec="))
                .or_else(|| l.strip_prefix("RuntimeMaxSec="))
        })
        .collect();
    assert_eq!(
        timeouts,
        ["infinity"],
        "systemd would kill a run that takes {took:?}"
    );
}

/// #721: A failed rollback step can leave the snapshot behind after the first trigger retires.
/// When a later request wakes recovery (restarting the edge and losing the waiting sender), its
/// staging failure must preserve the earlier rollback result with its stable result_id rather
/// than overwriting it.
#[test]
fn a_staging_failure_after_rollback_recovery_preserves_the_original_rollback_result() {
    let w = installed();
    w.sys.st.borrow_mut().ready = Ready::Except(vec!["1.5.0".into()]);
    // Fail unit reenable during rollback while edge/helper still restart, so the snapshot stays
    // behind after the first trigger retires.
    w.sys.fail("systemctl reenable picket-edge.service", 4);
    w.release("1.5.0", None);
    w.pending("1.5.0", Some("req-1"), false);
    let rollback = failed(&w, stage::ROLLBACK);
    assert_eq!(rollback.request_id.as_deref(), Some("req-1"));
    assert_eq!(rollback.version, "1.5.0");
    assert!(rollback.transfer_id.is_some());
    assert!(!w.pending_path().exists(), "first trigger retired");
    assert!(w.snapshot_exists(), "snapshot kept for recovery");

    // A second request arrives before the edge imports the rollback result. Recovery succeeds,
    // restarts the edge, and the waiting request then fails at stage because its sender is gone.
    w.release("1.6.0", None);
    w.sys.st.borrow_mut().payloads.clear();
    w.pending("1.6.0", Some("req-2"), false);
    let staged = failed(&w, stage::STAGE);
    assert_eq!(staged.request_id.as_deref(), Some("req-2"));
    assert_eq!(staged.version, "1.6.0");
    assert_ne!(staged.result_id, rollback.result_id);
    assert_ne!(staged.transfer_id, rollback.transfer_id);
    assert!(!w.snapshot_exists());
    assert!(!w.pending_path().exists());
    assert_eq!(w.current().as_deref(), Some("1.4.0"));
    assert_eq!(w.results(), vec![rollback.clone(), staged.clone()]);

    // Replaying req-1 is still recognized as duplicate even though staged (req-2) is latest.
    w.pending("1.5.0", Some("req-1"), false);
    assert_eq!(w.update(), RunEnd::Duplicate);
    assert_eq!(w.results(), vec![rollback, staged]);
}
