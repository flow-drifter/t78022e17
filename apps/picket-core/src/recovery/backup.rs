//! Taking an instance backup (decision record 0240, What a backup holds): a snapshot of the
//! instance under `recovery/work/<id>`, then its archive ([`super::archive`]).
//!
//! **Consistency without stopping core.** `VACUUM INTO` copies `core.db` as one read
//! transaction sees it. Every other file the snapshot holds is named by a row of that copy and
//! never changes once named: a blob's name is its hash, and a feed segment or key-set file is
//! written whole and fsynced before the row naming it commits, and never written again (decision
//! records 0003, 0060). So a hard link to each named file, taken after the copy, has the bytes
//! the row describes, unless a later change has already removed the file (a newer publication,
//! blob retention). Then the snapshot is taken again ([`MAX_ATTEMPTS`]). The links cost no space
//! until core removes the originals; the archive is streamed from them and they go when it ends.
//!
//! The LAN CA's files are copied while the caller holds the rotation lock (a rotation's commit
//! and its files change together), and the managed web certificate's under its own lock.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

use super::archive::{self, FileSum, Manifest, Source};
use super::ensure_private_dir;

/// Tables the snapshot holds empty: they follow the query logs and `metrics.db`, which a backup
/// leaves out (progress through hourly partitions by rowid, analysis waiting on records, metric
/// increments for `metrics.db`), and the browser lists, rebuilt at start. A recovered instance
/// starts with empty logs and metrics, as a new one does.
pub const CLEARED: &[&str] = &[
    "log_progress",
    "retro_progress",
    "retro_values",
    "trial_pending",
    "metric_outbox",
    "log_clamped",
    "dnssec_admitted",
    "cold_share_state",
    "activation_query_bounds",
    "activation_windows",
    "edge_events",
    "browser_lists",
];

/// What a backup leaves out, as the manifest says it.
pub const EXCLUDED: &[&str] = &[
    "query logs (logs/) and the progress of the work that reads them",
    "metrics (metrics.db)",
    "browser lists (lists/), rebuilt at start",
    "temporary and staged files (tmp/, staging/) and earlier recoveries (recovery/)",
    "the first admin password file (initial-password)",
];

/// Snapshots taken before giving up when files keep going away under them.
pub const MAX_ATTEMPTS: u32 = 5;

/// Where a snapshot reads the instance.
#[derive(Clone)]
pub struct Origin {
    pub data_dir: PathBuf,
    /// The directory `feeds/` and `bundles/` are under (the data directory, but for tests'
    /// fault-injecting stores).
    pub store_root: PathBuf,
    /// The running core, whose web-certificate lock is held while the managed web
    /// certificate's files are copied (`None` offline).
    pub core: Option<crate::state::SharedState>,
}

/// A snapshot under `recovery/work/<id>`: removed when dropped.
pub struct Snapshot {
    pub dir: PathBuf,
    pub manifest: Manifest,
    pub sources: Vec<Source>,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if let Err(e) = super::remove_any(&self.dir) {
            tracing::warn!(dir = %self.dir.display(), error = %format!("{e:#}"), "cannot remove a backup's snapshot");
        }
    }
}

impl Snapshot {
    /// The archive's bytes, written to `out`: the compressed size.
    pub fn write<W: std::io::Write>(&self, out: W) -> Result<u64> {
        archive::compress(&self.manifest, self.sources.clone(), out)
    }

    /// The bytes the snapshot added to the data disk (its copy of `core.db`; the links share
    /// their files).
    pub fn copied_bytes(&self) -> u64 {
        self.sources
            .iter()
            .find(|s| s.rel == "core.db")
            .map_or(0, |s| s.size)
    }
}

/// A file a snapshot row names went away before it was linked: take the snapshot again.
#[derive(Debug, thiserror::Error)]
#[error("{0} went away while the backup was taken")]
struct Gone(String);

/// Takes a snapshot of the instance at `from` (module docs), trying again while named files go
/// away under it.
pub fn snapshot(from: &Origin) -> Result<Snapshot> {
    let mut last = None;
    for _ in 0..MAX_ATTEMPTS {
        match snapshot_once(from) {
            Ok(s) => return Ok(s),
            Err(e) if e.downcast_ref::<Gone>().is_some() => {
                tracing::info!(error = %format!("{e:#}"), "a file of the backup's snapshot went away; taking it again");
                last = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last
        .unwrap_or_else(|| anyhow!("no attempt"))
        .context("the instance kept changing while the backup was taken; try again"))
}

fn snapshot_once(from: &Origin) -> Result<Snapshot> {
    let id = format!("b-{}", crate::util::random_hex(8));
    let dir = super::work_dir(&from.data_dir).join(&id);
    let data = dir.join(archive::DATA);
    ensure_private_dir(&data)?;
    // From here the directory goes with the snapshot, also on an error.
    let mut snap = Snapshot {
        dir,
        manifest: Manifest::default(),
        sources: Vec::new(),
    };
    let db = data.join("core.db");
    {
        let opts = crate::db::DbOptions::core(&from.data_dir);
        let c = crate::db::open_connection(&opts, 2048)?;
        c.execute("VACUUM INTO ?1", [db.to_string_lossy()])
            .context("snapshot core.db")?;
    }
    let mut links = Vec::new();
    let mut blob_files = Vec::new();
    {
        let c = rusqlite::Connection::open(&db)?;
        for t in CLEARED {
            c.execute(&format!("DELETE FROM \"{t}\""), [])
                .with_context(|| format!("clear {t} in the snapshot"))?;
        }
        // One file, no journal beside it.
        c.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
        let mut st = c.prepare("SELECT blake3 FROM blobs")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let b3: String = r.get(0)?;
            blob_files.push(b3);
        }
        drop(rows);
        drop(st);
        // A damaged store's files may be missing: its row makes the recovered instance rebuild
        // it, as this one does.
        let mut st = c.prepare(
            "SELECT s.dir, s.file, s.bytes FROM feed_segments s JOIN feed_store f ON f.dir = s.dir
             WHERE f.damaged IS NULL",
        )?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let dir: i64 = r.get(0)?;
            let file: String = r.get(1)?;
            let rel = format!("feeds/{dir}/{file}");
            links.push((
                rel.clone(),
                from.store_root.join(&rel),
                crate::util::nonneg(r.get(2)?),
            ));
        }
        drop(rows);
        drop(st);
        let mut st = c.prepare("SELECT dir, files_json FROM bundle_store WHERE damaged IS NULL")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let dir: i64 = r.get(0)?;
            let files: Vec<crate::store::keys::FileRow> =
                serde_json::from_str(&r.get::<_, String>(1)?).context("a bundle_store row's files")?;
            for f in files {
                let rel = format!("bundles/{dir}/{}", f.file);
                links.push((rel.clone(), from.store_root.join(&rel), f.bytes));
            }
        }
    }
    // A blob is in the store as its plain file, a feed file's gzip form, or both (`blobs`
    // module docs): each form that is there goes, and one must be.
    for b3 in blob_files {
        let rel = format!("{}/{}/{b3}", crate::blobs::BLOBS_DIR, b3.get(..2).unwrap_or("xx"));
        let mut found = false;
        for (rel, p) in [
            (rel.clone(), crate::blobs::path(&from.data_dir, &b3)?),
            (format!("{rel}.gz"), crate::blobs::gz_path(&from.data_dir, &b3)?),
        ] {
            match fs::symlink_metadata(&p) {
                Ok(m) if m.is_file() => {
                    links.push((rel, p, m.len()));
                    found = true;
                }
                Ok(_) => return Err(anyhow!("{} isn't a file", p.display())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("stat {}", p.display())),
            }
        }
        if !found {
            return Err(Gone(rel).into());
        }
    }
    let (mut blobs, mut segments, mut key_files) = (0u64, 0u64, 0u64);
    for (rel, src, size) in links {
        let dst = data.join(&rel);
        if let Some(p) = dst.parent() {
            ensure_private_dir(p)?;
        }
        match fs::hard_link(&src, &dst) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Gone(rel).into()),
            // Another file system (tests' stores) or no links allowed: a copy.
            Err(_) => match fs::copy(&src, &dst) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Gone(rel).into()),
                Err(e) => return Err(e).with_context(|| format!("copy {}", src.display())),
            },
        }
        let got = fs::metadata(&dst)?.len();
        if got != size {
            return Err(anyhow!("{rel} is {got} bytes; its row says {size}"));
        }
        match rel.split('/').next() {
            Some("blobs") => blobs += 1,
            Some("feeds") => segments += 1,
            _ => key_files += 1,
        }
        snap.sources.push(Source { rel, path: dst, size });
    }
    // The listed files: the marker and the key material.
    let mut listed = vec!["core.db".to_string()];
    for rel in archive::REQUIRED.iter().filter(|r| **r != "core.db") {
        copy_file(&from.data_dir, &data, rel)?;
        listed.push((*rel).to_string());
    }
    {
        let _web = from.core.as_ref().map(|s| s.lanca_rt.web_cert_lock());
        for rel in archive::OPTIONAL {
            match fs::symlink_metadata(from.data_dir.join(rel)) {
                Ok(m) if m.is_file() => {
                    copy_file(&from.data_dir, &data, rel)?;
                    listed.push((*rel).to_string());
                }
                _ => {}
            }
        }
    }
    let mut files = Vec::new();
    for rel in &listed {
        let p = data.join(rel);
        let (size, blake3) = hash_file(&p)?;
        files.push(FileSum {
            path: rel.clone(),
            size,
            blake3,
        });
        snap.sources.push(Source {
            rel: rel.clone(),
            path: p,
            size,
        });
    }
    let marker: crate::instance::Marker =
        serde_json::from_slice(&fs::read(data.join(crate::instance::MARKER))?)
            .context("the marker is unreadable")?;
    let fingerprint = crate::identity::fingerprint_from_cert_file(&data.join(crate::identity::IDENTITY_DIR))?;
    let lanca = crate::lanca::LanCa::load(&data.join(crate::lanca::LANCA_DIR))?;
    snap.manifest = Manifest {
        format: archive::FORMAT.into(),
        format_version: archive::FORMAT_VERSION,
        created_at: crate::util::now_ts(),
        core_version: picket_api::release_version().into(),
        core_schema: crate::db::schema::CORE.version,
        instance_id: marker.instance_id,
        fingerprint,
        lanca_fingerprint: lanca.fingerprint(),
        entries: snap.sources.len() as u64,
        bytes: snap.sources.iter().map(|s| s.size).sum(),
        blobs,
        feed_segments: segments,
        key_set_files: key_files,
        files,
        excluded: EXCLUDED.iter().map(|s| (*s).to_string()).collect(),
    };
    Ok(snap)
}

fn copy_file(from: &Path, to: &Path, rel: &str) -> Result<()> {
    let dst = to.join(rel);
    if let Some(p) = dst.parent() {
        ensure_private_dir(p)?;
    }
    fs::copy(from.join(rel), &dst).with_context(|| format!("copy {rel}"))?;
    Ok(())
}

/// A file's size and BLAKE3 (hex).
pub fn hash_file(p: &Path) -> Result<(u64, String)> {
    let mut h = blake3::Hasher::new();
    let f = fs::File::open(p).with_context(|| format!("open {}", p.display()))?;
    let n = std::io::copy(&mut std::io::BufReader::with_capacity(256 * 1024, f), &mut h)?;
    Ok((n, h.finalize().to_hex().to_string()))
}
