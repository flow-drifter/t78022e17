//! A copy of a running core's data directory. The plugins' tests (`crates/picket-plugin-tests`) include this
//! file too.

use std::path::Path;
use std::time::Duration;

/// Copies a core's data directory into `to` as one consistent state, whether that core still runs
/// or not: each SQLite database through `VACUUM INTO` (its last committed state, never a torn copy
/// of a file being written), then every other file. A blob is renamed into place before a row
/// names it, so every blob the copied rows name is there whole; `staging/` and `tmp/` stay empty
/// (start empties them anyway).
///
/// It doesn't wait for the core to stop: a core cancelled while its heavy lane still holds jobs
/// keeps its state alive in this process (the jobs hold it and the lane holds the jobs), so its
/// tasks never all end and its directory stays locked until the test process exits.
pub fn snapshot_dir(from: &Path, to: &Path) {
    snapshot_dbs(from, to);
    copy_files(from, to);
}

/// The entries of `dir`, none when a running core removed it after its parent's listing named it.
fn entries(dir: &Path) -> Vec<std::fs::DirEntry> {
    match std::fs::read_dir(dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        r => r.unwrap().map(Result::unwrap).collect(),
    }
}

fn snapshot_dbs(from: &Path, to: &Path) {
    for e in entries(from) {
        let name = e.file_name().to_string_lossy().into_owned();
        let t = to.join(&name);
        if e.file_type().unwrap().is_dir() {
            if name != "staging" && name != "tmp" {
                std::fs::create_dir_all(&t).unwrap();
                snapshot_dbs(&e.path(), &t);
            }
        } else if name.ends_with(".db") {
            let c = rusqlite::Connection::open(e.path()).unwrap();
            c.busy_timeout(Duration::from_secs(60)).unwrap();
            c.execute("VACUUM INTO ?1", [t.to_str().unwrap()])
                .unwrap_or_else(|err| panic!("VACUUM INTO {}: {err}", t.display()));
        }
    }
}

fn copy_files(from: &Path, to: &Path) {
    for e in entries(from) {
        let name = e.file_name().to_string_lossy().into_owned();
        let t = to.join(&name);
        let kind = e.file_type().unwrap();
        if kind.is_dir() {
            std::fs::create_dir_all(&t).unwrap();
            if name != "staging" && name != "tmp" {
                copy_files(&e.path(), &t);
            }
        } else if kind.is_file()
            && ![".db", ".db-wal", ".db-shm", ".db-journal"]
                .iter()
                .any(|s| name.ends_with(s))
        {
            match std::fs::copy(e.path(), &t) {
                // A running core may remove a file after the listing named it.
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                r => {
                    r.unwrap();
                }
            }
        }
    }
}
