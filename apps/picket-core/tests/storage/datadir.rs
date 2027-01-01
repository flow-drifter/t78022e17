//! The "Core data directory" suite (build-and-test.md §5): `init` on an empty directory, each
//! allowed leftover and each case it must refuse, cut off at each step; `run` without the
//! marker; `identity`; `probe` against the same core, another core and nothing listening;
//! `passwd`; two instances side by side (core.md §13, storage.md §2).

use crate::common;

use std::fs;
use std::path::Path;

use common::*;
use picket_core::identity::Identity;
use picket_core::instance::{self, INIT_FILE, INIT_STEPS, InitOptions, InitStep, MARKER};

fn init_args(dir: &Path, web: u16, edge: u16) -> Vec<String> {
    vec![
        "init".into(),
        "--data-dir".into(),
        dir.display().to_string(),
        "--web-port".into(),
        web.to_string(),
        "--edge-port".into(),
        edge.to_string(),
    ]
}

fn run_init(dir: &Path, web: u16, edge: u16) -> std::process::Output {
    let args = init_args(dir, web, edge);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_bin(&refs)
}

fn stdout(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn init_on_empty_dir_prints_password_once_and_writes_marker_last() {
    let d = tempfile::tempdir().unwrap();
    let (w, e) = free_ports();
    let o = run_init(d.path(), w, e);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let pw = fs::read_to_string(d.path().join(instance::INITIAL_PASSWORD)).unwrap();
    let pw = pw.trim();
    assert_eq!(pw.len(), 24);
    assert_eq!(stdout(&o).matches(pw).count(), 1, "printed once");
    let marker: serde_json::Value =
        serde_json::from_slice(&fs::read(d.path().join(MARKER)).unwrap()).unwrap();
    assert_eq!(marker["format"], 1);
    assert_eq!(marker["instance_id"].as_str().unwrap().len(), 32);
    assert!(marker["created_at"].as_str().is_some());
    assert!(!d.path().join(INIT_FILE).exists());
    for f in [
        "core.db",
        "metrics.db",
        "identity/core.key",
        "identity/core.crt",
        "lanca/ca.key",
        "lanca/ca.crt",
        "secrets.key",
        "logs",
        "blobs",
        "lists",
        "staging",
        "tmp",
    ] {
        assert!(d.path().join(f).exists(), "{f}");
    }
    use std::os::unix::fs::PermissionsExt;
    for f in [
        instance::INITIAL_PASSWORD,
        "identity/core.key",
        "identity/core.crt",
        "lanca/ca.key",
        "lanca/ca.crt",
        "secrets.key",
    ] {
        let m = fs::metadata(d.path().join(f)).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o600, "{f}");
    }
    // The settings init was given.
    let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
    let wp: String = c
        .query_row(
            "SELECT value_json FROM settings WHERE key = 'web.port'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(wp, w.to_string());
}

#[test]
fn init_into_missing_dir_creates_it() {
    let d = tempfile::tempdir().unwrap();
    let target = d.path().join("nested/core");
    let (w, e) = free_ports();
    let o = run_init(&target, w, e);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(target.join(MARKER).exists());
}

#[test]
fn allowed_leftovers() {
    // lost+found
    let d = tempfile::tempdir().unwrap();
    fs::create_dir(d.path().join("lost+found")).unwrap();
    let (w, e) = free_ports();
    assert_eq!(run_init(d.path(), w, e).status.code(), Some(0));
    assert!(d.path().join("lost+found").is_dir());

    // A pre-placed identity is kept.
    let d = tempfile::tempdir().unwrap();
    let id = Identity::create(&d.path().join("identity")).unwrap();
    let o = run_init(d.path(), w, e);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains(&id.fingerprint));
    let printed = run_bin(&["identity", "--data-dir", &d.path().display().to_string()]);
    assert_eq!(stdout(&printed).trim(), id.fingerprint);

    // An empty identity/ counts as none: init fills it.
    let d = tempfile::tempdir().unwrap();
    fs::create_dir(d.path().join("identity")).unwrap();
    assert_eq!(run_init(d.path(), w, e).status.code(), Some(0));
    assert!(d.path().join("identity/core.key").exists());
}

#[test]
fn refusals_name_what_they_found_and_change_nothing() {
    let (w, e) = free_ports();
    type Setup = Box<dyn Fn(&Path)>;
    let cases: Vec<(&str, Setup)> = vec![
        (
            "stray.txt",
            Box::new(|p: &Path| fs::write(p.join("stray.txt"), b"x").unwrap()),
        ),
        (
            "somedir",
            Box::new(|p: &Path| fs::create_dir(p.join("somedir")).unwrap()),
        ),
        (
            "core.db",
            Box::new(|p: &Path| fs::write(p.join("core.db"), b"not ours").unwrap()),
        ),
        (
            ".hidden",
            Box::new(|p: &Path| fs::write(p.join(".hidden"), b"x").unwrap()),
        ),
    ];
    for (name, setup) in cases {
        let d = tempfile::tempdir().unwrap();
        setup(d.path());
        let before = listing(d.path());
        let o = run_init(d.path(), w, e);
        assert_eq!(o.status.code(), Some(78), "{name}: not tried again");
        assert!(stderr(&o).contains(name), "{name}: {}", stderr(&o));
        assert_eq!(listing(d.path()), before, "{name}: nothing changed");
    }
    // An unusable pre-placed identity.
    let d = tempfile::tempdir().unwrap();
    fs::create_dir(d.path().join("identity")).unwrap();
    fs::write(d.path().join("identity/core.key"), b"garbage").unwrap();
    let o = run_init(d.path(), w, e);
    assert_eq!(o.status.code(), Some(78));
    assert!(stderr(&o).contains("identity"));
    assert_eq!(listing(d.path()), vec!["identity"]);
    // A complete instance (marker included) is refused.
    let d = tempfile::tempdir().unwrap();
    assert_eq!(run_init(d.path(), w, e).status.code(), Some(0));
    let before = listing(d.path());
    let core_db = fs::read(d.path().join("core.db")).unwrap();
    let o = run_init(d.path(), w, e);
    assert_eq!(o.status.code(), Some(78));
    assert!(stderr(&o).contains(MARKER));
    assert_eq!(listing(d.path()), before);
    assert_eq!(fs::read(d.path().join("core.db")).unwrap(), core_db);
}

#[test]
fn init_cut_off_at_each_step_then_restarted() {
    let (w, e) = free_ports();
    for &stop in INIT_STEPS {
        for preplaced in [false, true] {
            let d = tempfile::tempdir().unwrap();
            let pre = preplaced.then(|| Identity::create(&d.path().join("identity")).unwrap().fingerprint);
            let opts = InitOptions {
                data_dir: d.path().to_path_buf(),
                web_port: Some(w),
                edge_port: Some(e),
                stop_after: Some(stop),
                ..Default::default()
            };
            let r = instance::init(&opts);
            assert!(r.is_err(), "{stop:?}");
            assert!(
                d.path().join(INIT_FILE).exists(),
                "{stop:?}: the init file is still there"
            );
            if stop == InitStep::MarkerWritten {
                // The instance is complete: init refuses, run accepts (and drops the init file).
                let o = run_init(d.path(), w, e);
                assert_ne!(o.status.code(), Some(0));
                assert!(stderr(&o).contains(MARKER));
                let (child, port) = spawn_run(d.path());
                let fp =
                    picket_core::identity::fingerprint_from_cert_file(&d.path().join("identity")).unwrap();
                wait_for_core(port, &fp);
                kill(child);
                assert!(!d.path().join(INIT_FILE).exists());
                continue;
            }
            // No marker yet: run refuses with 78.
            let o = run_bin(&["run", "--data-dir", &d.path().display().to_string()]);
            assert_eq!(o.status.code(), Some(78), "{stop:?}: {}", stderr(&o));
            // A new init cleans up and starts over.
            let o = run_init(d.path(), w, e);
            assert_eq!(
                o.status.code(),
                Some(0),
                "{stop:?} preplaced={preplaced}: {}",
                stderr(&o)
            );
            assert!(stdout(&o).contains("interrupted init"), "{stop:?}");
            assert!(d.path().join(MARKER).exists());
            assert!(!d.path().join(INIT_FILE).exists());
            let fp = picket_core::identity::fingerprint_from_cert_file(&d.path().join("identity")).unwrap();
            if let Some(pre) = pre {
                assert_eq!(fp, pre, "{stop:?}: a pre-placed identity survives the restart");
            }
            // Nothing from the first attempt is left over: the password file matches the hash.
            let pw = fs::read_to_string(d.path().join(instance::INITIAL_PASSWORD)).unwrap();
            let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
            let hash: String = c
                .query_row("SELECT password_argon2id FROM ui_account", [], |r| r.get(0))
                .unwrap();
            assert!(
                picket_core::web::auth::verify_password(pw.trim(), &hash),
                "{stop:?}"
            );
        }
    }
}

#[test]
fn run_without_marker_exits_78_naming_the_directory() {
    let d = tempfile::tempdir().unwrap();
    let o = run_bin(&["run", "--data-dir", &d.path().display().to_string()]);
    assert_eq!(o.status.code(), Some(78));
    assert!(
        stderr(&o).contains(&d.path().display().to_string()),
        "{}",
        stderr(&o)
    );
    // It created nothing.
    assert!(listing(d.path()).is_empty());
    // A missing directory too.
    let o = run_bin(&[
        "run",
        "--data-dir",
        &d.path().join("absent").display().to_string(),
    ]);
    assert_eq!(o.status.code(), Some(78));
    assert!(!d.path().join("absent").exists());
}

#[test]
fn another_schema_version_exits_78() {
    // A core.db that no upgrade starts from, too old or newer,
    // exits 78 naming both versions, and the file is left as it was.
    for v in [7, 999] {
        let (d, _, _, _) = init_dir();
        {
            let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
            c.execute_batch(&format!("PRAGMA user_version = {v}")).unwrap();
        }
        let o = run_bin(&["run", "--data-dir", &d.path().display().to_string()]);
        assert_eq!(o.status.code(), Some(78));
        let err = stderr(&o);
        assert!(err.contains(&format!("schema version {v};")), "{err}");
        assert!(
            err.contains(&format!(
                "reads version {}.",
                picket_core::db::schema::CORE.version
            )),
            "{err}"
        );
        let what = if v == 7 {
            "older than this release can upgrade"
        } else {
            "newer release"
        };
        assert!(err.contains(what), "{err}");
        let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
        let after: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(after, v);
    }
}

#[test]
fn another_metrics_db_version_or_missing_core_db_exits_78() {
    // storage.md §5: either database of another schema version exits 78; a marker without its
    // core.db is a broken data directory, never a reason to start empty.
    let (d, _, _, _) = init_dir();
    {
        let c = rusqlite::Connection::open(d.path().join("metrics.db")).unwrap();
        c.execute_batch("PRAGMA user_version = 999").unwrap();
    }
    let o = run_bin(&["run", "--data-dir", &d.path().display().to_string()]);
    assert_eq!(o.status.code(), Some(78));
    assert!(stderr(&o).contains("metrics.db"), "{}", stderr(&o));

    let (d, _, _, _) = init_dir();
    for f in ["core.db", "core.db-wal", "core.db-shm"] {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort test fixture cleanup")]
        let _ = fs::remove_file(d.path().join(f));
    }
    let o = run_bin(&["run", "--data-dir", &d.path().display().to_string()]);
    assert_eq!(o.status.code(), Some(78));
    assert!(stderr(&o).contains("core.db"), "{}", stderr(&o));
    assert!(!d.path().join("core.db").exists(), "run never creates a database");
}

#[test]
fn identity_probe_and_two_instances_side_by_side() {
    let (a, out_a, _, _) = init_dir();
    let (b, out_b, _, _) = init_dir();
    assert_ne!(out_a.fingerprint, out_b.fingerprint);
    let o = run_bin(&["identity", "--data-dir", &a.path().display().to_string()]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o).trim(), out_a.fingerprint);

    let (ca, edge_a) = spawn_run(a.path());
    let (cb, edge_b) = spawn_run(b.path());
    wait_for_core(edge_a, &out_a.fingerprint);
    wait_for_core(edge_b, &out_b.fingerprint);
    let probe = |port: u16, fp: &str| {
        run_bin(&[
            "probe",
            &format!("https://127.0.0.1:{port}"),
            "--expect-identity",
            fp,
        ])
        .status
        .code()
    };
    assert_eq!(probe(edge_a, &out_a.fingerprint), Some(0), "the same core");
    assert_eq!(probe(edge_b, &out_b.fingerprint), Some(0), "the same core");
    assert_eq!(probe(edge_a, &out_b.fingerprint), Some(3), "another core");
    assert_eq!(probe(edge_b, &out_a.fingerprint), Some(3), "another core");
    kill(ca);
    kill(cb);
    // Nothing listening: the port is bound, so no other test gets it.
    let closed = picket_proxy::testkit::ports::closed_port();
    let port = closed.local_addr().unwrap().port();
    assert_eq!(probe(port, &out_a.fingerprint), Some(4));
}

/// `reset-listeners` recovers an instance whose edge port holds a default HTTP port: the edge
/// port stays, the HTTP port it holds moves to the next free one, a bind address that can't be
/// bound goes, and it prints the ports it set.
#[test]
fn reset_listeners_keeps_the_edge_port() {
    for (edge, web, downloads) in [(8443, 8445, 8444), (8444, 8443, 8445)] {
        let d = tempfile::tempdir().unwrap();
        instance::init(&InitOptions {
            data_dir: d.path().to_path_buf(),
            web_port: Some(18443),
            downloads_port: Some(18444),
            metrics_port: Some(18445),
            edge_port: Some(edge),
            ..Default::default()
        })
        .unwrap();
        let db = d.path().join("core.db");
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch(
                r#"INSERT OR REPLACE INTO settings(key, value_json) VALUES
                   ('edge_api.bind', '"0.0.0.0"'), ('web.bind', '"192.0.2.1"'),
                   ('downloads.http_port', '8080'), ('web.tls', '"off"')"#,
            )
            .unwrap();
        let dir = d.path().display().to_string();
        let o = run_bin(&["reset-listeners", "--data-dir", &dir]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let out = stdout(&o);
        for want in [
            format!("administration on port {web}"),
            format!("downloads on port {downloads}"),
            format!("edge API on port {edge}"),
        ] {
            assert!(out.contains(&want), "{want}: {out}");
        }
        let s = picket_core::settings::load(&rusqlite::Connection::open(&db).unwrap()).unwrap();
        assert_eq!(
            (s.web.port, s.downloads.port, s.edge_api.port),
            (web, downloads, edge)
        );
        assert_eq!((s.web.bind, s.edge_api.bind), (None, None));
        assert_eq!(s.downloads.http_port, None);
        assert!(!s.metrics.enabled);
        assert_eq!(s.web.tls, picket_core::settings::WebTls::Managed);
        assert!(
            picket_core::settings::validate(&s).is_empty(),
            "{:?}",
            picket_core::settings::validate(&s)
        );
    }
}

/// The console's names and addresses go back to their defaults, or to the addresses given; names
/// whose default these settings don't allow stay.
#[test]
fn reset_listeners_resets_what_the_console_answers_to() {
    let (d, _, _, _) = init_dir();
    let db = d.path().join("core.db");
    let dir = d.path().display().to_string();
    let load = || picket_core::settings::load(&rusqlite::Connection::open(&db).unwrap()).unwrap();
    let locked_out = |edge_name: &str| {
        common::set_settings(
            d.path(),
            serde_json::json!({
                "web": {"names": ["old.home.arpa"], "addresses": ["192.0.2.1"]},
                "edge_dns": {"name": edge_name},
            }),
        );
    };
    locked_out("dns.home.arpa");
    let o = run_bin(&["reset-listeners", "--data-dir", &dir]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains("picket.home.arpa"), "{}", stdout(&o));
    assert!(load().web.names.is_empty() && load().web.addresses.is_empty());

    locked_out("picket.home.arpa");
    let o = run_bin(&[
        "reset-listeners",
        "--data-dir",
        &dir,
        "--web-addresses",
        "192.0.2.7",
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(load().web.names, ["old.home.arpa"]);
    assert_eq!(load().web.addresses, ["192.0.2.7"]);
}

#[test]
fn passwd_sets_a_new_password_offline() {
    let (d, out, _, _) = init_dir();
    let mut child = std::process::Command::new(bin())
        .args(["passwd", "--data-dir"])
        .arg(d.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"a brand new password\n")
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(
        !d.path().join(instance::INITIAL_PASSWORD).exists(),
        "initial-password goes with the first change"
    );
    let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
    let hash: String = c
        .query_row("SELECT password_argon2id FROM ui_account", [], |r| r.get(0))
        .unwrap();
    assert!(picket_core::web::auth::verify_password(
        "a brand new password",
        &hash
    ));
    assert!(!picket_core::web::auth::verify_password(&out.password, &hash));
    // An empty or control-character password changes nothing.
    for invalid in [b"\n".as_slice(), b"bad\tpass\n".as_slice()] {
        let mut child = std::process::Command::new(bin())
            .args(["passwd", "--data-dir"])
            .arg(d.path())
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(invalid).unwrap();
        assert_ne!(child.wait_with_output().unwrap().status.code(), Some(0));
    }
    // A short non-empty password is accepted (no 12-character minimum).
    let mut child = std::process::Command::new(bin())
        .args(["passwd", "--data-dir"])
        .arg(d.path())
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"short\n").unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let hash: String = c
        .query_row("SELECT password_argon2id FROM ui_account", [], |r| r.get(0))
        .unwrap();
    assert!(picket_core::web::auth::verify_password("short", &hash));
    // --generate prints one.
    let o = run_bin(&[
        "passwd",
        "--data-dir",
        &d.path().display().to_string(),
        "--generate",
    ]);
    assert_eq!(o.status.code(), Some(0));
    let pw = stdout(&o).trim().to_string();
    let hash: String = c
        .query_row("SELECT password_argon2id FROM ui_account", [], |r| r.get(0))
        .unwrap();
    assert!(picket_core::web::auth::verify_password(&pw, &hash));
    // Without an instance: 78.
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(
        run_bin(&[
            "passwd",
            "--data-dir",
            &empty.path().display().to_string(),
            "--generate"
        ])
        .status
        .code(),
        Some(78)
    );
}

#[test]
fn edges_add_registers_an_edge() {
    let (d, _, _, _) = init_dir();
    let fp = picket_api::ids::fingerprint_spki(b"an edge key");
    let dir = d.path().display().to_string();
    let o = run_bin(&[
        "edges",
        "add",
        "--data-dir",
        &dir,
        "--name",
        "ucg-fiber",
        "--key",
        &fp,
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let id = stdout(&o).trim().to_string();
    assert!(id.starts_with("gw-"));
    let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
    let (name, key): (String, String) = c
        .query_row("SELECT name, key_sha256 FROM edges WHERE id = ?1", [&id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!((name.as_str(), key.as_str()), ("ucg-fiber", fp.as_str()));
    // The same key again is refused; so is a bad key.
    assert_ne!(
        run_bin(&[
            "edges",
            "add",
            "--data-dir",
            &dir,
            "--name",
            "other",
            "--key",
            &fp
        ])
        .status
        .code(),
        Some(0)
    );
    assert_ne!(
        run_bin(&[
            "edges",
            "add",
            "--data-dir",
            &dir,
            "--name",
            "x",
            "--key",
            "SHA256:nope"
        ])
        .status
        .code(),
        Some(0)
    );
}

#[test]
fn edges_add_is_refused_while_an_accepted_recovery_waits() {
    use picket_core::recovery;

    let (d, _, _, _) = init_dir();
    let dir = d.path();
    let path = dir.to_str().unwrap();
    let fp = picket_api::ids::fingerprint_spki(b"pending recovery edge key");

    // Seed a pending edge so the test checks both `edges` and `edge_pending` stay untouched.
    rusqlite::Connection::open(dir.join("core.db"))
        .unwrap()
        .execute(
            "INSERT INTO edge_pending(key_sha256, first_seen, last_seen, claimed_name)
             VALUES (?1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'ucg-fiber')",
            [&fp],
        )
        .unwrap();

    let scratch = tempfile::tempdir().unwrap();
    let archive = scratch.path().join("instance.tar.zst");
    for (cmd, arg) in [("backup", "--output"), ("recover", "--archive")] {
        let out = run_bin(&[cmd, "--data-dir", path, arg, archive.to_str().unwrap()]);
        assert!(out.status.success(), "{}", stderr(&out));
    }
    let op = recovery::read_state(dir)
        .unwrap()
        .current
        .expect("accepted recovery recorded");
    assert_eq!(op.phase, recovery::Phase::Accepted);

    let db_before = fs::read(dir.join("core.db")).unwrap();
    let refused = run_bin(&[
        "edges",
        "add",
        "--data-dir",
        path,
        "--name",
        "ucg-fiber",
        "--key",
        &fp,
    ]);
    assert_eq!(refused.status.code(), Some(78), "{}", stderr(&refused));
    assert!(stdout(&refused).is_empty(), "{}", stdout(&refused));
    let err = stderr(&refused);
    assert!(err.contains(&op.id), "{err}");
    assert!(err.contains("Start core"), "{err}");

    assert_eq!(fs::read(dir.join("core.db")).unwrap(), db_before);
    let conn = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    let edges: i64 = conn
        .query_row("SELECT count(*) FROM edges", [], |r| r.get(0))
        .unwrap();
    let pending: i64 = conn
        .query_row(
            "SELECT count(*) FROM edge_pending WHERE key_sha256 = ?1",
            [&fp],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(edges, 0);
    assert_eq!(pending, 1);
    drop(conn);

    // Once the accepted recovery is installed and confirmed, `edges add` succeeds.
    {
        let _lock = instance::lock_data_dir(dir).unwrap();
        let at = recovery::at_start(dir).unwrap();
        assert_eq!(at.unconfirmed.as_deref(), Some(op.id.as_str()));
        recovery::confirm_start(dir, &at).unwrap();
    }
    let added = run_bin(&[
        "edges",
        "add",
        "--data-dir",
        path,
        "--name",
        "ucg-fiber",
        "--key",
        &fp,
    ]);
    assert_eq!(added.status.code(), Some(0), "{}", stderr(&added));
    let id = stdout(&added).trim().to_string();
    assert!(id.starts_with("gw-"), "{id}");
    let conn = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    let (name, key): (String, String) = conn
        .query_row("SELECT name, key_sha256 FROM edges WHERE id = ?1", [&id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!((name.as_str(), key.as_str()), ("ucg-fiber", fp.as_str()));
    let pending_after: i64 = conn
        .query_row(
            "SELECT count(*) FROM edge_pending WHERE key_sha256 = ?1",
            [&fp],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending_after, 0);
}

#[test]
fn the_binary_stops_cleanly_on_sigterm() {
    // systemd and the container entry point stop core with SIGTERM; a clean stop exits 0, so
    // `Restart=on-failure` and Docker's on-failure policy leave it stopped.
    let (d, out, _, _) = init_dir();
    let (mut child, edge) = spawn_run(d.path());
    wait_for_core(edge, &out.fingerprint);
    let killed = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    // The exit, waited for on a thread of its own so the wait has a bound.
    let pid = child.id().to_string();
    let (exited_tx, exited) = std::sync::mpsc::channel();
    std::thread::spawn(move || exited_tx.send(child.wait()));
    let status = match exited.recv_timeout(std::time::Duration::from_secs(60)) {
        Ok(s) => s.unwrap(),
        Err(_) => {
            std::process::Command::new("kill")
                .args(["-KILL", &pid])
                .status()
                .ok();
            panic!("core didn't stop within 60 s of SIGTERM");
        }
    };
    assert_eq!(status.code(), Some(0));
    // Nothing is left listening.
    let o = run_bin(&[
        "probe",
        &format!("https://127.0.0.1:{edge}"),
        "--expect-identity",
        &out.fingerprint,
    ]);
    assert_eq!(o.status.code(), Some(4));
}

/// A stop during the start, or as soon as it is done, ends core soon and cleanly.
#[test]
fn the_binary_stops_during_and_right_after_its_start() {
    use std::io::BufRead as _;
    use std::os::unix::process::ExitStatusExt as _;
    let (d, _, _, _) = init_dir();
    // After so many lines of the log, up to the one that says it has started.
    for after in 1.. {
        let mut child = std::process::Command::new(bin())
            .args(["run", "--any-port", "--data-dir"])
            .arg(d.path())
            .env_remove("RUST_LOG")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut log = std::io::BufReader::new(child.stderr.take().unwrap()).lines();
        let mut started = false;
        for _ in 0..after {
            started = log.next().unwrap().unwrap().contains("picket-core started");
            if started {
                break;
            }
        }
        let pid = rustix::process::Pid::from_child(&child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        // It ends when core has, and the test's own limit bounds the wait.
        let rest = log.map_while(Result::ok).count();
        let status = child.wait().unwrap();
        // Before core watches for it, the signal ends it by itself.
        let clean = status.code() == Some(0) || status.signal() == Some(15);
        assert!(clean, "after {after} lines, {rest} more: {status:?}");
        if started {
            assert_eq!(status.code(), Some(0));
            break;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_process_per_data_directory() {
    // A newer CLI (or a second `run`) against a live core must not check, clean or write under
    // it: it fails at once with 75, and changes nothing.
    let c = start_core(Some(serde_json::json!({"web": {"tls": "off"}}))).await;
    let dir = c.dir.path().display().to_string();
    let staged = c.dir.path().join("staging").join("download.part");
    fs::write(&staged, b"in progress").unwrap();
    let hash = || {
        rusqlite::Connection::open(c.dir.path().join("core.db"))
            .unwrap()
            .query_row("SELECT password_argon2id FROM ui_account", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap()
    };
    let before = hash();
    let o = run_bin(&["passwd", "--data-dir", &dir, "--generate"]);
    assert_eq!(o.status.code(), Some(75), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("another picket-core process"),
        "{}",
        stderr(&o)
    );
    assert_eq!(hash(), before);
    let key = picket_api::ids::fingerprint_spki(b"an edge key");
    let o = run_bin(&["edges", "add", "--data-dir", &dir, "--name", "e", "--key", &key]);
    assert_eq!(o.status.code(), Some(75), "{}", stderr(&o));
    let o = run_bin(&["run", "--data-dir", &dir]);
    assert_eq!(o.status.code(), Some(75), "{}", stderr(&o));
    assert!(staged.exists(), "the second run cleaned nothing");
    assert!(c.dir.path().join("initial-password").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn start_failures_a_restart_can_fix_are_not_78() {
    // An occupied administration port is temporary, so systemd must restart Core.
    let (d, _, _, _) = init_dir();
    let [_busy, _, _] = occupy_listener_ports(d.path());
    let stop = tokio_util::sync::CancellationToken::new();
    let e = picket_core::run::start(d.path(), stop.clone())
        .await
        .err()
        .unwrap();
    stop.cancel();
    assert_eq!(e.code, 1, "{}", e.message);
    assert!(e.message.contains("administration port"), "{}", e.message);
}

/// Starts a core on `dir` in this process, riding out the moment another test's forked child
/// holds a copy of the directory's lock (as [`start_core_with`] does).
async fn start_on(
    dir: &Path,
    stop: &tokio_util::sync::CancellationToken,
) -> Result<picket_core::state::SharedState, picket_core::error::ExitError> {
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let mut retry = common::wait::Retry::new(
        std::time::Duration::from_secs(2),
        std::time::Duration::from_millis(20),
        std::time::Duration::from_millis(20),
    );
    loop {
        match picket_core::run::start_with(dir, stop.clone(), opts.clone()).await {
            Err(e) if e.code == picket_core::error::EXIT_IN_USE && retry.again().await => {}
            r => return r.map(|(state, _)| state),
        }
    }
}

/// SQLite reports a failed read of `core.db` as damage, so a configuration that can't be read lets the
/// service start again, and it starts once the read works. A provider core can't run doesn't.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_read_of_the_configuration_is_no_refusal() {
    let (d, _, _, _) = init_dir();
    let db = d.path().join("core.db");
    let stop = tokio_util::sync::CancellationToken::new();
    let whole = unread_table(&db, "feed_providers");
    let e = start_on(d.path(), &stop).await.err().unwrap();
    assert_eq!(e.code, 1, "{e}");
    assert!(e.message.contains("malformed"), "{e}");
    assert!(e.message.contains("picket-core recover"), "{e}");

    fs::write(&db, whole).unwrap();
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            "INSERT INTO feed_providers(id, name, enabled, module, config_json, trigger_json)
             VALUES ('gone', 'Gone', 1, 'gone', '{}', '{}')",
        )
        .unwrap();
    let e = start_on(d.path(), &stop).await.err().unwrap();
    assert_eq!(e.code, picket_core::error::EXIT_CONFIG, "{e}");
    assert!(e.message.contains("feed_provider gone"), "{e}");

    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("DELETE FROM feed_providers WHERE id = 'gone'")
        .unwrap();
    start_on(d.path(), &stop).await.map(drop).unwrap();
    stop.cancel();
}

/// An edge's stored hello that can't be parsed doesn't keep core from starting. Stored status that can't
/// be read does, with exit 1, and nothing is lost: core starts once the read works.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_needs_the_edges_status_but_not_a_whole_hello() {
    let (d, _, _, _) = init_dir();
    let db = d.path().join("core.db");
    let token = tokio_util::sync::CancellationToken::new;
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            r#"INSERT INTO edges(id, name, key_sha256, settings_json, created_at) VALUES
                 ('e1', 'one', 'SHA256:one', '{}', ''), ('e2', 'two', 'SHA256:two', '{}', '');
               INSERT INTO edge_status(edge_id, last_seen, hello_json) VALUES
                 ('e1', '2026-12-01T00:00:00Z', '{'),
                 ('e2', '2026-12-01T00:00:00Z', '{"arch": "x86_64", "reported_key": "SHA256:two"}');
               INSERT INTO edge_external_health(edge_id, name, status, checked_at_unix)
                 VALUES ('e2', 'check', 'ok', 1);"#,
        )
        .unwrap();
    let whole = unread_table(&db, "edge_external_health");
    let e = start_on(d.path(), &token()).await.err().unwrap();
    assert_eq!(e.code, 1, "{e}");
    // Its databases are closed once it lets go of the directory.
    let let_go = async || instance::lock_data_dir(d.path()).is_ok();
    assert!(common::wait::poll_within(std::time::Duration::from_secs(30), let_go).await);
    fs::write(&db, whole).unwrap();
    let stop = token();
    let state = start_on(d.path(), &stop).await.unwrap();
    let live = |id: &str| state.edges.hub.live(id);
    assert!(live("e1").last_seen.is_some() && live("e1").hello.is_none());
    assert_eq!(live("e2").hello.unwrap().arch, "x86_64");
    assert_eq!(live("e2").external_health.len(), 1);
    stop.cancel();
}

/// Makes `table` in the database at `db` unreadable: SQLite finds its first page damaged, as it does
/// after a read that failed. Returns the file as it was.
fn unread_table(db: &Path, table: &str) -> Vec<u8> {
    let (page, size): (i64, i64) = rusqlite::Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT rootpage, page_size FROM sqlite_master, pragma_page_size WHERE name = ?1",
            [table],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let whole = fs::read(db).unwrap();
    let mut unread = whole.clone();
    let at = usize::try_from((page - 1) * size).unwrap();
    unread[at..at + usize::try_from(size).unwrap()].fill(0);
    fs::write(db, unread).unwrap();
    whole
}

/// When no build or feed run was interrupted, opening the state, refreshing the definitions and the
/// clean-ups at the start write nothing, so they need no space on a full disk. SQLite writes a page for a `DELETE` without a
/// condition even when the table is empty.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_with_nothing_to_clear_writes_nothing_to_core_db() {
    let (d, _, _, _) = init_dir();
    let open = || {
        let opts = picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            clock_synced: Some(true),
            disk_watch: false,
            ..Default::default()
        };
        picket_core::run::open_headless(d.path(), tokio_util::sync::CancellationToken::new(), opts)
    };
    let refresh = |core: &picket_core::state::AppState| {
        let (db, modules) = (core.db.clone(), core.config.modules.clone());
        async move {
            db.write(move |c| {
                let tx = c.transaction()?;
                picket_core::config::store::refresh_effective(&tx, jiff::Timestamp::UNIX_EPOCH, &modules)?;
                picket_core::config::store::refresh_feeds_effective(
                    &tx,
                    jiff::Timestamp::UNIX_EPOCH,
                    &modules,
                )?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }
    };
    // The first start records the LAN CA's root and the definitions' intents. Its WAL goes as it
    // closes.
    let first = open().await.unwrap();
    refresh(&first).await;
    drop(first);
    let core = open().await.unwrap();
    let wal = || fs::metadata(d.path().join("core.db-wal")).unwrap().len();
    assert_eq!(wal(), 0, "opening the state wrote to core.db");
    refresh(&core).await;
    assert_eq!(wal(), 0, "refreshing the definitions wrote to core.db");
    picket_core::compiler::clear_interrupted(&core.db).await.unwrap();
    assert_eq!(wal(), 0, "clearing no build's work wrote to core.db");
    assert_eq!(
        picket_core::feeds::store::forget_open_runs(&core.db)
            .await
            .unwrap(),
        0
    );
    assert_eq!(wal(), 0, "forgetting no feed run wrote to core.db");
    // The WAL shows a write.
    core.db
        .write(|c| Ok::<_, anyhow::Error>(c.execute_batch(INTERRUPTED)?))
        .await
        .unwrap();
    assert!(wal() > 0);
}

/// What an interrupted build and an interrupted feed run leave in core.db.
const INTERRUPTED: &str = "
    INSERT INTO bundle_build_blobs(bundle_id, blake3) VALUES ('interrupted', 'ab');
    INSERT INTO feed_run_ids(id, feed_id, at) VALUES (1000, 'interrupted', '2026-12-01T00:00:00Z');
    INSERT INTO feed_runs_open(run_id, feed_id, started_at) VALUES (1000, 'interrupted', '2026-12-01T00:00:00Z');";

/// A start clears what an interrupted build and an interrupted feed run left. When it can't, as on
/// a full disk, it leaves the rows, which nothing uses, and goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_clears_interrupted_work_and_goes_on_when_it_cannot() {
    // Only the interrupted work's rows: the builds and feed runs of this start clear their own.
    const REFUSE: &str = "
        CREATE TRIGGER refuse_build BEFORE DELETE ON bundle_build_blobs WHEN OLD.bundle_id = 'interrupted'
            BEGIN SELECT RAISE(ABORT, 'refused'); END;
        CREATE TRIGGER refuse_run BEFORE DELETE ON feed_runs_open WHEN OLD.run_id = 1000
            BEGIN SELECT RAISE(ABORT, 'refused'); END;";
    for (refused, left) in [(false, vec![0, 0, 0]), (true, vec![1, 1, 1])] {
        let (d, _, _, _) = init_dir();
        let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
        c.execute_batch(INTERRUPTED).unwrap();
        if refused {
            c.execute_batch(REFUSE).unwrap();
        }
        drop(c);
        let stop = tokio_util::sync::CancellationToken::new();
        let state = start_on(d.path(), &stop)
            .await
            .unwrap_or_else(|e| panic!("refused: {refused}: {}", e.message));
        let rows: Vec<i64> = state
            .db
            .read(|c| {
                [
                    "SELECT count(*) FROM bundle_build_blobs WHERE bundle_id = 'interrupted'",
                    "SELECT count(*) FROM feed_run_ids WHERE id = 1000",
                    "SELECT count(*) FROM feed_runs_open WHERE run_id = 1000",
                ]
                .into_iter()
                .map(|sql| Ok::<_, anyhow::Error>(c.query_row(sql, [], |r| r.get(0))?))
                .collect()
            })
            .await
            .unwrap();
        assert_eq!(rows, left, "refused: {refused}");
        stop.cancel();
    }
}

/// Issue 82: a core cancelled while its heavy lane holds a running job and a queued one that
/// holds the core's state releases that state, and with it the data directory's lock, once its
/// tasks end: a new core starts on the same directory in the same process.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_core_releases_its_directory() {
    use picket_core::scheduler::Priority;
    let (d, _, _, _) = init_dir();
    let stop = tokio_util::sync::CancellationToken::new();
    let state = start_on(d.path(), &stop).await.unwrap();
    let started = std::sync::Arc::new(tokio::sync::Notify::new());
    let signal = started.clone();
    state
        .scheduler
        .heavy
        .submit_fn("test_blocked", "a", Priority::P0, move || async move {
            signal.notify_one();
            std::future::pending::<()>().await;
            Ok(())
        });
    let held = state.clone();
    state
        .scheduler
        .heavy
        .submit_fn("test_holds_state", "b", Priority::P3, move || async move {
            drop(held);
            Ok(())
        });
    tokio::time::timeout(std::time::Duration::from_secs(60), started.notified())
        .await
        .expect("the blocking job started");
    // Running while the core is up: its lock refuses a second core on the directory.
    let other = tokio_util::sync::CancellationToken::new();
    let e = picket_core::run::start_with(d.path(), other.clone(), Default::default())
        .await
        .err()
        .expect("the directory is in use");
    assert_eq!(e.code, picket_core::error::EXIT_IN_USE, "{}", e.message);
    let weak = std::sync::Arc::downgrade(&state);
    stop.cancel();
    drop(state);
    let released = common::wait::poll_within(std::time::Duration::from_secs(60), || {
        let gone = weak.strong_count() == 0;
        async move { gone }
    })
    .await;
    assert!(
        released,
        "the cancelled core's state is still held ({} owners)",
        weak.strong_count()
    );
    let again = tokio_util::sync::CancellationToken::new();
    let state = start_on(d.path(), &again)
        .await
        .expect("a restart on the same directory");
    assert!(!state.scheduler.heavy.is_closed());
    again.cancel();
}

/// #64: a headless state runs no heavy-lane worker to close the lane when it stops. Dropping
/// it with a queued job that holds the state, as the stores' maintenance after a publish does,
/// still releases the state and the directory's lock: the same process opens the directory
/// again at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_headless_state_releases_its_directory() {
    use picket_core::scheduler::Priority;
    let (d, _, _, _) = init_dir();
    let opts = || picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let stop = tokio_util::sync::CancellationToken::new();
    let headless = picket_core::run::open_headless(d.path(), stop.clone(), opts())
        .await
        .unwrap();
    let held = headless.state().clone();
    let queued =
        headless
            .scheduler
            .heavy
            .submit_fn("test_holds_state", "a", Priority::P3, move || async move {
                drop(held);
                Ok(())
            });
    assert!(
        matches!(queued, picket_core::scheduler::Submitted::Queued),
        "{queued:?}"
    );
    let weak = std::sync::Arc::downgrade(headless.state());
    stop.cancel();
    drop(headless);
    assert_eq!(weak.strong_count(), 0, "the queued job no longer holds the state");
    let again = picket_core::run::open_headless(d.path(), tokio_util::sync::CancellationToken::new(), opts())
        .await
        .expect("the directory is free again");
    assert!(!again.scheduler.heavy.is_closed());
}

/// #18: a build's context holds the directory's lock, as core's state did for the build jobs
/// that held it: a build stepped by hand, or a write it queued, that outlives the state keeps
/// another opener out until it goes.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_context_keeps_the_directory_locked() {
    let (d, _, _, _) = init_dir();
    let opts = || picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let headless =
        picket_core::run::open_headless(d.path(), tokio_util::sync::CancellationToken::new(), opts())
            .await
            .unwrap();
    let cx = picket_core::compiler::BuildCx::of(headless.state());
    drop(headless);
    assert!(
        picket_core::instance::lock_data_dir(d.path()).is_err(),
        "the context holds the lock"
    );
    drop(cx);
    picket_core::instance::lock_data_dir(d.path()).expect("the directory is free once the context goes");
}

/// A database that outlives core's state (in a detached task, a stream) holds the directory's
/// lock: when the lock is free, the last connection is closed and its WAL is gone, so the next
/// start never reads the files while they change.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_database_keeps_the_directory_locked() {
    type Keep = fn(&picket_core::state::AppState) -> Box<dyn std::any::Any>;
    let holders: [(&str, Keep); 3] = [
        ("core.db", |s| Box::new(s.db.clone())),
        ("metrics.db", |s| Box::new(s.metrics_db.clone())),
        ("a stream", |s| Box::new(s.db.stream_reader().unwrap())),
    ];
    let (d, _, _, _) = init_dir();
    let locked = || picket_core::instance::lock_data_dir(d.path()).is_err();
    for (what, keep) in holders {
        let opts = picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            clock_synced: Some(true),
            disk_watch: false,
            ..Default::default()
        };
        let stop = tokio_util::sync::CancellationToken::new();
        let headless = picket_core::run::open_headless(d.path(), stop, opts)
            .await
            .unwrap();
        let held = keep(headless.state());
        drop(headless);
        assert!(locked(), "{what} is open");
        drop(held);
        assert!(!locked(), "{what} is closed");
        for wal in ["core.db-wal", "metrics.db-wal"] {
            assert!(!d.path().join(wal).exists(), "{wal} is there after {what} closed");
        }
    }
}

/// #18: a failure's write queued behind others keeps the directory's lock after its future is
/// gone (a stop drops it) and core's state with it: the write runs on the database's writer
/// later, and nothing else may open the directory until it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_queued_failure_write_keeps_the_directory_locked() {
    let (d, _, _, _) = init_dir();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let headless =
        picket_core::run::open_headless(d.path(), tokio_util::sync::CancellationToken::new(), opts)
            .await
            .unwrap();
    let cx = picket_core::compiler::BuildCx::of(headless.state());
    // The writer is held until the test lets it go.
    let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let db = headless.state().db.clone();
    let blocker = tokio::spawn(async move {
        db.write(move |_| {
            held_tx.send(()).ok();
            go_rx.recv().ok();
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    held_rx.await.unwrap();
    // The failure's write is queued behind it, and its future goes.
    let waited = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        picket_core::compiler::fail(&cx, "b", "a test failure", None, false),
    )
    .await;
    assert!(waited.is_err(), "the write waits behind the held writer");
    drop(cx);
    drop(headless);
    assert!(
        picket_core::instance::lock_data_dir(d.path()).is_err(),
        "the queued write holds the lock"
    );
    go_tx.send(()).unwrap();
    blocker.await.unwrap().unwrap();
    let unlocked = common::wait::poll_within(std::time::Duration::from_secs(10), || {
        let free = picket_core::instance::lock_data_dir(d.path()).is_ok();
        async move { free }
    })
    .await;
    assert!(unlocked, "the lock is still held after the write");
}

#[test]
fn init_accepts_and_persists_reachable_addresses() {
    let d = tempfile::tempdir().unwrap();
    let (w, e) = free_ports();
    let mut args = init_args(d.path(), w, e);
    args.extend([
        "--web-addresses".into(),
        "192.168.42.5,::ffff:192.168.42.5,fd00::5".into(),
    ]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = run_bin(&refs);
    assert!(result.status.success(), "{}", stderr(&result));
    let conn = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
    let settings = picket_core::settings::load(&conn).unwrap();
    assert_eq!(settings.web.addresses, ["192.168.42.5", "fd00::5"]);

    let bad = tempfile::tempdir().unwrap();
    let mut args = init_args(bad.path(), w, e);
    args.extend(["--web-addresses".into(), "192.168.42.5/24".into()]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(!run_bin(&refs).status.success());
    assert!(!bad.path().join(MARKER).exists());
}

fn set_confirmed_release(dir: &Path, version: &str) {
    let mut marker = instance::read_marker(dir).unwrap().unwrap();
    marker.confirmed_release = version.into();
    fs::write(dir.join(MARKER), serde_json::to_vec(&marker).unwrap()).unwrap();
}

#[test]
fn release_info_reports_the_compiled_upgrade_floor_without_an_instance() {
    let out = run_bin(&["release-info"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("{} {}\n", picket_api::VERSION, instance::UPGRADE_FLOOR)
    );
}

fn install_backup_trial(dir: &Path) -> std::path::PathBuf {
    use picket_core::recovery;

    let archive = dir.join("instance.tar.zst");
    for (cmd, arg) in [("backup", "--output"), ("recover", "--archive")] {
        let out = run_bin(&[
            cmd,
            "--data-dir",
            dir.to_str().unwrap(),
            arg,
            archive.to_str().unwrap(),
        ]);
        assert!(out.status.success(), "{}", stderr(&out));
    }
    fs::write(dir.join("logs/probe"), b"before restore").unwrap();
    let _lock = instance::lock_data_dir(dir).unwrap();
    let id = recovery::at_start(dir).unwrap().unconfirmed.unwrap();
    assert!(!dir.join("logs/probe").exists());
    recovery::previous_dir(dir, &id)
}

#[test]
fn offline_edits_are_refused_when_the_floor_prevents_trial_rollback() {
    let (d, _, _, _) = init_dir();
    let dir = d.path();
    let prev = install_backup_trial(dir);
    set_confirmed_release(&prev, "0.0.0");
    let path = dir.to_str().unwrap();
    let run = run_bin(&["run", "--data-dir", path]);
    assert_eq!(run.status.code(), Some(78), "{}", stderr(&run));
    assert!(stderr(&run).contains("upgrade floor"));
    assert!(stderr(&run).contains("and start it once, then this one"));
    let key = picket_api::ids::fingerprint_spki(b"an edge key");
    let db = fs::read(dir.join("core.db")).unwrap();
    for out in [
        run_bin(&["passwd", "--generate", "--data-dir", path]),
        run_bin(&[
            "edges",
            "add",
            "--data-dir",
            path,
            "--name",
            "edge",
            "--key",
            &key,
        ]),
    ] {
        assert_eq!(out.status.code(), Some(78), "{}", stderr(&out));
        assert!(stderr(&out).contains("recovery"), "{}", stderr(&out));
    }
    assert_eq!(fs::read(dir.join("core.db")).unwrap(), db);
    assert_eq!(fs::read(prev.join("logs/probe")).unwrap(), b"before restore");
}

#[test]
fn run_restores_the_supported_instance_after_a_below_floor_backup_trial() {
    use picket_core::recovery;

    let (d, init, _, _) = init_dir();
    let dir = d.path();
    install_backup_trial(dir);
    set_confirmed_release(dir, "0.0.0");
    let (child, _) = spawn_run(dir);
    kill(child);
    assert_eq!(instance::require_marker(dir).unwrap(), init.marker);
    assert_eq!(fs::read(dir.join("logs/probe")).unwrap(), b"before restore");
    assert_eq!(
        recovery::read_state(dir).unwrap().recent[0].phase,
        recovery::Phase::Failed
    );
}

#[test]
fn upgrade_floor_refuses_before_cleanup_or_writes() {
    let (d, init, _, _) = init_dir();
    assert_eq!(init.marker.confirmed_release, picket_api::VERSION);
    let dir = d.path();
    let db = fs::read(dir.join("core.db")).unwrap();
    fs::write(dir.join("staging/pending"), b"untouched").unwrap();
    for (cmd, below) in [("run", "0.0.0"), ("passwd", "0.0.0"), ("run", "0.0.0-build.9")] {
        set_confirmed_release(dir, below);
        let marker = fs::read(dir.join(MARKER)).unwrap();
        let out = run_bin(&[cmd, "--data-dir", dir.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(78), "{}", stderr(&out));
        assert!(stderr(&out).contains("upgrade floor"));
        assert_eq!(fs::read(dir.join("core.db")).unwrap(), db);
        assert_eq!(fs::read(dir.join(MARKER)).unwrap(), marker);
        assert_eq!(fs::read(dir.join("staging/pending")).unwrap(), b"untouched");
        assert!(!dir.join("recovery").exists());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_confirms_the_release_only_after_startup() {
    let (d, init, _, _) = init_dir();
    let dir = d.path();
    // The development floor and build version coincide. Exercise the same-schema
    // switch in the direction a package rollback takes.
    set_confirmed_release(dir, "999.0.0");
    let stop = tokio_util::sync::CancellationToken::new();
    let state = start_on(dir, &stop).await.unwrap();
    let marker = instance::require_marker(dir).unwrap();
    assert_eq!(marker.confirmed_release, picket_api::VERSION);
    assert_eq!(marker.instance_id, init.marker.instance_id);
    assert_eq!(state.identity.fingerprint, init.fingerprint);
    assert!(state.recovery.confirmed());
    let journal = picket_core::recovery::read_state(dir).unwrap();
    let op = journal.latest().unwrap();
    assert_eq!(op.phase, picket_core::recovery::Phase::Completed);
    assert_eq!(op.upgrade_to.as_deref(), Some(picket_api::VERSION));
    let prev = picket_core::recovery::previous_dir(dir, &op.id);
    assert_eq!(
        instance::require_marker(&prev).unwrap().confirmed_release,
        "999.0.0"
    );
    stop.cancel();
}

/// Another build of the same `X.Y.Z` is another release: it takes a snapshot and is tried. The floor, which
/// SemVer puts above its own pre-releases, doesn't refuse their data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pre_release_of_the_floor_upgrades_as_any_release_does() {
    use picket_core::recovery;

    let (d, _, _, _) = init_dir();
    let dir = d.path();
    let old = format!("{}-0", instance::UPGRADE_FLOOR);
    set_confirmed_release(dir, &old);
    let stop = tokio_util::sync::CancellationToken::new();
    let state = start_on(dir, &stop).await.unwrap();
    assert!(state.recovery.confirmed());
    let op = recovery::read_state(dir).unwrap().latest().unwrap().clone();
    assert_eq!(op.phase, recovery::Phase::Completed);
    assert_eq!(op.upgrade_to.as_deref(), Some(picket_api::VERSION));
    let confirmed = |dir: &Path| instance::require_marker(dir).unwrap().confirmed_release;
    assert_eq!(confirmed(dir), picket_api::VERSION);
    assert_eq!(confirmed(&recovery::previous_dir(dir, &op.id)), old);
    stop.cancel();
}

/// What a release can't read of the settings and objects that the one before it stored would quietly become a
/// default, so it doesn't take over. Core itself still starts with such a value: one bad row stops nothing.
#[test]
fn a_release_that_cant_read_a_stored_value_doesnt_take_over() {
    let (d, _, _, _) = init_dir();
    let dir = d.path();
    let store = |sql: &str| {
        let db = rusqlite::Connection::open(dir.join("core.db")).unwrap();
        db.execute_batch(sql).unwrap();
    };
    store("INSERT INTO settings(key, value_json) VALUES ('of.another_release', '1')");
    let (child, _) = spawn_run(dir);
    kill(child);

    store(
        "INSERT INTO edges(id, name, key_sha256, settings_json, created_at)
         VALUES ('e1', 'Home', 'k', '[', '2026-01-01T00:00:00.000000Z');
         INSERT INTO bundles(id, name, purpose, max_shard_keys)
         VALUES ('b1', 'b1', 'block', 50000), ('b2', 'b2', 'block', 50000);
         INSERT INTO bundle_feeds(bundle_id, feed_id, tier) VALUES ('b2', 'f', 'lukewarm')",
    );
    set_confirmed_release(dir, "999.0.0");
    for code in [1, 78] {
        let out = run_bin(&["run", "--data-dir", dir.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(code), "{}", stderr(&out));
        let why = "would use defaults for: of.another_release of Core's settings, \
                   edge settings of edge e1, tier of bundle b2";
        assert!(stderr(&out).contains(why), "{}", stderr(&out));
    }
    assert_eq!(
        instance::require_marker(dir).unwrap().confirmed_release,
        "999.0.0"
    );
}

#[test]
fn upgrade_failure_restores_the_stopped_instance_and_requires_an_explicit_retry() {
    use picket_core::recovery;

    let (d, _, _, _) = init_dir();
    let dir = d.path();
    let [busy, _, _] = occupy_listener_ports(dir);
    set_confirmed_release(dir, "999.0.0");
    fs::write(dir.join("logs/probe"), b"old").unwrap();
    let original = ["core.db", "metrics.db", MARKER, "identity/core.key", "logs/probe"]
        .map(|name| (name, fs::read(dir.join(name)).unwrap()));
    let run = || run_bin(&["run", "--data-dir", dir.to_str().unwrap()]);
    let retry = || run_bin(&["retry-upgrade", "--data-dir", dir.to_str().unwrap()]);
    assert_eq!(retry().status.code(), Some(78));
    let first = run();
    assert_eq!(first.status.code(), Some(1), "{}", stderr(&first));
    assert!(
        stderr(&first).contains("administration port"),
        "{}",
        stderr(&first)
    );
    let journal = recovery::read_state(dir).unwrap();
    let trial = journal.latest().unwrap();
    assert_eq!(trial.phase, recovery::Phase::Starting);
    let parked = recovery::previous_dir(dir, &trial.id);
    let passwd = run_bin(&["passwd", "--generate", "--data-dir", dir.to_str().unwrap()]);
    assert_eq!(passwd.status.code(), Some(78), "{}", stderr(&passwd));
    assert_eq!(retry().status.code(), Some(78), "rollback is still pending");
    fs::write(dir.join("logs/probe"), b"changed").unwrap();
    assert_eq!(fs::read(parked.join("logs/probe")).unwrap(), b"old");
    for _ in 0..2 {
        let again = run();
        assert_eq!(again.status.code(), Some(78), "{}", stderr(&again));
        assert!(stderr(&again).contains("rolled back"), "{}", stderr(&again));
        assert!(!parked.exists());
        assert!(!recovery::failed_dir(dir, &trial.id).exists());
        for (name, bytes) in &original {
            assert_eq!(&fs::read(dir.join(name)).unwrap(), bytes, "{name}");
        }
    }
    // Even a valid backup cannot authorize the failed release to start.
    let archive = dir.join("instance.tar.zst");
    let backup = run_bin(&[
        "backup",
        "--data-dir",
        dir.to_str().unwrap(),
        "--output",
        archive.to_str().unwrap(),
    ]);
    assert!(backup.status.success(), "{}", stderr(&backup));
    let before = recovery::read_state(dir).unwrap();
    let failure = before.latest().unwrap();
    assert_eq!(failure.id, trial.id);
    assert!(failure.error.as_deref().unwrap().contains("administration port"));
    assert!(before.blocked_upgrades.contains(picket_api::VERSION));
    let rejected = run_bin(&[
        "recover",
        "--data-dir",
        dir.to_str().unwrap(),
        "--archive",
        archive.to_str().unwrap(),
    ]);
    assert_eq!(rejected.status.code(), Some(78), "{}", stderr(&rejected));
    assert!(stderr(&rejected).contains("retry-upgrade"));
    assert_eq!(recovery::read_state(dir).unwrap(), before);
    assert_eq!(run().status.code(), Some(78));
    assert!(retry().status.success());
    assert_eq!(run().status.code(), Some(1), "the port is still busy");
    assert_eq!(run().status.code(), Some(78), "the retry also rolled back");
    drop(busy);
    let mut interrupted = recovery::read_state(dir).unwrap();
    let second = interrupted.latest().unwrap();
    assert_ne!(second.id, trial.id);
    let leftover = recovery::failed_dir(dir, &second.id);
    assert!(!leftover.exists());
    // Recreate a stop just after Unpark, before at_start settles the journal and cleans up.
    fs::create_dir_all(&leftover).unwrap();
    fs::write(leftover.join("core.db"), b"failed trial").unwrap();
    interrupted.current = Some(interrupted.recent.remove(0));
    // A different release had already rolled back. Settling this failure and
    // authorizing a retry must both preserve the earlier release's block.
    let earlier = std::collections::BTreeSet::from(["0.0.1".to_owned()]);
    interrupted.blocked_upgrades.clone_from(&earlier);
    recovery::write_state(dir, &interrupted).unwrap();
    assert!(retry().status.success());
    let (child, _) = spawn_run(dir);
    kill(child);
    assert!(!leftover.exists());
    let state = recovery::read_state(dir).unwrap();
    assert_eq!(state.blocked_upgrades, earlier);
    assert_eq!(state.recent[0].phase, recovery::Phase::Completed);
    assert_eq!(state.recent[1].phase, recovery::Phase::Failed);
    // Once the clock is synchronised, core dates it anew.
    let kept = state.recent.iter().find(|op| op.id == failure.id).unwrap();
    assert_eq!((kept.phase, &kept.error), (failure.phase, &failure.error));
    assert_eq!(
        instance::require_marker(dir).unwrap().confirmed_release,
        picket_api::VERSION
    );
    assert_eq!(retry().status.code(), Some(78), "this release already retried");
}
