//! The reader of connection names (`names::run`) between the edge's socket and Suricata, for which
//! a shell script stands in. Its counters carry the script's process id, so that a test can tell
//! that it is gone.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread::JoinHandle;
use std::time::Duration;

use picket_edge_helper::names::{Options, run};
use picket_helper_api::names::{Kind, Report};

const ALIVE: &str = r#"echo '{"event_type":"stats","stats":{"decoder":{"pkts":'$$'}}}'"#;
/// Longer than any test.
const NEVER: Duration = Duration::from_secs(600);

struct World {
    dir: tempfile::TempDir,
    edge: UnixListener,
    options: Options,
}

fn world(suricata: &str) -> World {
    let dir = tempfile::Builder::new()
        .tempdir_in(picket_helper_api::socket_test_base())
        .unwrap();
    let program = dir.path().join("suricata");
    // Written and closed by another process: a child another test starts meanwhile can't hold it
    // open, which would make running it fail.
    let made = std::process::Command::new("sh")
        .args(["-c", r#"printf '%s\n' "$1" > "$0""#])
        .arg(&program)
        .arg(format!("#!/bin/sh\n{suricata}"))
        .status()
        .unwrap();
    assert!(made.success());
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("names.sock");
    World {
        edge: UnixListener::bind(&socket).unwrap(),
        options: Options {
            socket,
            edge_uid: rustix::process::geteuid().as_raw(),
            suricata: program,
            dir: dir.path().to_path_buf(),
            frozen: NEVER,
        },
        dir,
    }
}

type Reader = JoinHandle<anyhow::Result<()>>;

impl World {
    /// Starts the reader and takes its connection, as the edge does.
    fn start(self) -> (Reader, BufReader<UnixStream>, tempfile::TempDir) {
        let options = self.options;
        let reader = std::thread::spawn(move || run(&options));
        let (stream, _) = self.edge.accept().unwrap();
        (reader, BufReader::new(stream), self.dir)
    }
}

fn next(edge: &mut BufReader<UnixStream>) -> Report {
    let mut line = String::new();
    edge.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

/// The process id in the script's counters.
fn pid(edge: &mut BufReader<UnixStream>) -> u64 {
    match next(edge) {
        Report::Alive(c) => c.packets,
        other => panic!("{other:?}"),
    }
}

fn gone(pid: u64) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
}

#[test]
fn it_passes_names_on_until_the_edge_lets_go() {
    let name = r#"echo '{"event_type":"alert","flow":{"src_ip":"2001:0db8:0000:0000:0000:0000:0000:0010","dest_ip":"2001:db8:1::20","src_port":40000,"dest_port":443},"tls":{"sni":"a.example"}}'"#;
    let w = world(&format!("{ALIVE}\necho 'no JSON'\n{name}\nexec sleep 1000"));
    let (reader, mut edge, dir) = w.start();
    let suricata = pid(&mut edge);
    let Report::Name(c) = next(&mut edge) else {
        panic!()
    };
    assert_eq!(c.client.to_string(), "2001:db8::10");
    assert_eq!((c.server.to_string().as_str(), c.port), ("2001:db8:1::20", 443));
    assert_eq!((c.kind, c.name.as_str()), (Kind::Tls, "a.example"));
    // Its configuration names the folder with the rules.
    let config = std::fs::read_to_string(dir.path().join("suricata.yaml")).unwrap();
    assert!(config.contains(&format!("default-rule-path: \"{}\"", dir.path().display())));
    assert!(dir.path().join("names.rules").exists());

    assert!(!gone(suricata));
    drop(edge);
    reader.join().unwrap().unwrap();
    assert!(gone(suricata));
}

#[test]
fn a_frozen_suricata_is_killed_and_an_ended_one_is_an_error() {
    let mut w = world(&format!("{ALIVE}\nexec sleep 1000"));
    w.options.frozen = Duration::from_secs(3);
    let (reader, mut edge, _dir) = w.start();
    let suricata = pid(&mut edge);
    let e = reader.join().unwrap().unwrap_err().to_string();
    assert!(e.contains("no sign of life"), "{e}");
    assert!(gone(suricata));

    let (reader, mut edge, _dir) = world(&format!("{ALIVE}\nkill -9 $$")).start();
    pid(&mut edge);
    let e = reader.join().unwrap().unwrap_err().to_string();
    assert!(e.contains("Suricata ended: signal: 9"), "{e}");
}

/// Its counters go on, but not its search for old connections: first the passes, then what it looked at.
#[test]
fn a_suricata_that_forgets_no_connections_any_more_is_killed() {
    let mut w = world(
        r#"n=0 passes=0 checked=0
while :; do
    n=$((n + 1))
    if [ $n -le 10 ]; then passes=$n; elif [ $n -le 20 ]; then checked=$n; fi
    echo '{"event_type":"stats","stats":{"decoder":{"pkts":'$$'},"flow":{"mgr":{"full_hash_pass":'$passes',"flows_checked":'$checked'}}}}'
    sleep 0.25 2>/dev/null
done"#,
    );
    w.options.frozen = Duration::from_secs(4);
    let (reader, mut edge, _dir) = w.start();
    // As long as they go on it is left alone, for longer than that.
    let suricata = pid(&mut edge);
    for _ in 1..20 {
        assert_eq!(pid(&mut edge), suricata);
    }
    let e = reader.join().unwrap().unwrap_err().to_string();
    assert!(e.contains("forgot no old connections"), "{e}");
    assert!(gone(suricata));
}

#[test]
fn it_runs_nothing_for_anybody_but_the_edge() {
    let mut w = world("exec sleep 1000");
    w.options.edge_uid += 1;
    let e = run(&w.options).unwrap_err().to_string();
    assert!(e.contains("not the edge"), "{e}");
    assert!(!w.dir.path().join("suricata.yaml").exists());
}
