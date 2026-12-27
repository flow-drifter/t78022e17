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
//! **Damaged files.** Each file is checked as it is streamed, as a recovery checks it: a backup
//! with a file that isn't what its row says fails, and names it ([`report_damage`]). A damaged feed
//! store or key set is marked so, and core builds it again. Nothing rebuilds a deleted feed's
//! store: once marked, the snapshot leaves it out, so it doesn't block the next backup.
//!
//! The LAN CA's files are copied while the caller holds the rotation lock (a rotation's commit
//! and its files change together), and the managed web certificate's under its own lock.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use rusqlite::OptionalExtension;

use super::archive::{self, FileSum, Manifest, Source};
use super::ensure_private_dir;

/// Tables the snapshot holds empty: they follow the query logs and `metrics.db`, which a backup
/// leaves out (progress through hourly partitions by rowid, analysis waiting on records, the lookup
/// waterfalls of query records, metric increments for `metrics.db`), and the generated browser
/// lists, rebuilt at start. A recovered instance starts with empty logs and metrics, as a
/// new one does.
pub const CLEARED: &[&str] = &[
    "log_progress",
    "retro_progress",
    "retro_values",
    "trial_pending",
    "metric_outbox",
    "log_clamped",
    "cold_share_state",
    "activation_query_bounds",
    "activation_windows",
    "edge_events",
    // Keyed by a query record's (edge, boot, seq), with the results that only those rows name.
    "lookup_trace_queries",
    "lookup_trace_results",
    "browser_lists",
    // A build's work table, emptied at start anyway: what it marks as pending goes below.
    "bundle_build_blobs",
];

/// Positions in the left-out logs that rows the snapshot keeps hold, reset in the snapshot: an
/// alert's evidence backfill (the partitions' rowids it still copies) and a running tier dry
/// run's place in the partitions it replays, which starts again.
const RESET: &[&str] = &[
    "UPDATE alert_evidence_rules SET backfill_json = NULL",
    "UPDATE tier_dry_runs SET progress_json = NULL WHERE status = 'running'",
];

/// What a backup leaves out, as the manifest says it.
pub const EXCLUDED: &[&str] = &[
    "query logs (logs/) and the progress of the work that reads them",
    "metrics (metrics.db)",
    "generated browser lists (lists/), rebuilt at start",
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
    from: Origin,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if let Err(e) = super::remove_any(&self.dir) {
            tracing::warn!(dir = %self.dir.display(), error = %format!("{e:#}"), "cannot remove a backup's snapshot");
        }
    }
}

impl Snapshot {
    /// The archive's bytes, written to `out`: the compressed size. Fails at the first damaged file
    /// (module docs).
    pub fn write<W: std::io::Write>(&self, out: W) -> Result<u64> {
        archive::compress(&self.manifest, self.sources.clone(), out).map_err(|e| report_damage(&self.from, e))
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
            Err(e) => match e.downcast::<Gone>() {
                Ok(gone) => {
                    tracing::info!(error = %gone, "a file of the backup's snapshot went away; taking it again");
                    last = Some(gone);
                }
                Err(e) => return Err(report_damage(from, e)),
            },
        }
    }
    // Missing at every attempt: more likely lost than replaced each time.
    Err(match last {
        Some(Gone(rel)) => {
            let why = format!("{rel} is missing, or the instance kept changing while the backup was taken");
            report_damage(from, archive::Damaged::new(&rel, why).into())
        }
        None => anyhow!("no attempt"),
    })
}

/// Adds to a backup's failure over a damaged file what the administrator can do. A damaged feed
/// store or key set is marked first: a running core rebuilds it at once, a stopped one at its next
/// start. The rebuild of a feed's store reads what its files still hold, so its administrator is
/// told to wait for it rather than back up without the store.
fn report_damage(from: &Origin, e: anyhow::Error) -> anyhow::Error {
    let Some(d) = e.downcast_ref::<archive::Damaged>() else {
        return e;
    };
    match remedy(from, d) {
        Ok(Some(what)) => anyhow!("{e:#}. {what}"),
        Ok(None) => e,
        Err(why) => {
            tracing::warn!(file = %d.rel, error = %format!("{why:#}"), "cannot handle a damaged file a backup found");
            e
        }
    }
}

fn remedy(from: &Origin, d: &archive::Damaged) -> Result<Option<String>> {
    use archive::Kind;
    let again = Some(if from.core.is_some() {
        "It is marked as damaged and core rebuilds it if it is still in use: take the backup again once \
         that is done"
            .to_string()
    } else {
        "It is marked as damaged and core rebuilds it if it is still in use: start core, and take the \
         backup again once that is done"
            .to_string()
    });
    let open = || crate::db::open_connection(&crate::db::DbOptions::core(&from.data_dir), 2048);
    match archive::classify(&d.rel) {
        Some(Kind::Segment(dir, file)) => {
            if let Some(core) = &from.core {
                let reg = core.entries.registry();
                let path = from.store_root.join(&d.rel);
                let seg = reg
                    .view(dir)
                    .and_then(|v| v.segs.iter().find(|s| s.path() == path).cloned());
                if let Some(seg) = seg {
                    reg.found_damage_in(dir, &[seg], &format!("{file}: {}", d.why));
                }
            } else {
                crate::store::control::set_damaged(&open()?, dir, Some(&d.why))?;
            }
            Ok(again)
        }
        Some(Kind::KeySetFile(dir, _)) => {
            let c = open()?;
            let bundle: Option<String> = c
                .query_row(
                    "SELECT bundle_id FROM bundle_store WHERE dir = ?1",
                    [crate::util::sat_i64(dir)],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(b) = bundle {
                if let Some(core) = &from.core {
                    core.keys.registry().found_damage_in(
                        &b,
                        &from.store_root.join(&d.rel),
                        &crate::store::StoreError::Corrupt(d.why.clone()),
                    );
                } else {
                    crate::store::keys::set_damaged(&c, &b, Some(&d.why))?;
                }
            }
            Ok(again)
        }
        Some(Kind::Blob(b3) | Kind::BlobGz(b3)) => blob_remedy(&open()?, &from.data_dir.join(&d.rel), &b3),
        _ => Ok(None),
    }
}

/// What the administrator can do about the damaged blob `b3` at `path`: core has no other copy.
fn blob_remedy(c: &rusqlite::Connection, path: &Path, b3: &str) -> Result<Option<String>> {
    let user = |sql: &str| c.query_row(sql, [b3], |r| r.get::<_, String>(0)).optional();
    let otherwise = if let Some(feed) = user("SELECT feed_id FROM manual_files WHERE blob = ?1")? {
        format!("delete the file and save the list of the manual feed {feed} again")
    } else if let Some(feed) = user("SELECT feed_id FROM feed_runs WHERE blob = ?1 ORDER BY id DESC LIMIT 1")?
    {
        format!(
            "core removes it after the short-term retention once the feed {feed} has newer files, unless a \
             rebuild of the feed would still read it; deleting the feed removes it too"
        )
    } else if let Some(bundle) =
        user("SELECT bundle_id FROM bundle_version_blobs WHERE blake3 = ?1 ORDER BY bundle_id LIMIT 1")?
    {
        format!(
            "delete the file and build the bundle {bundle} again; an older version's file goes once no edge \
             uses that version and the short-term retention has passed"
        )
    } else if let Some(provider) =
        user("SELECT provider_id FROM verdict_set_blobs WHERE blake3 = ?1 ORDER BY provider_id LIMIT 1")?
    {
        format!(
            "delete the file and restart core, which writes the verdict set of the lookup provider {provider} \
             again if its newest version needs the file; an older version's file goes once no edge uses that \
             version and the short-term retention has passed"
        )
    } else {
        "restart core, which copies its own edge release in again; core removes other files some time after \
         their last use"
            .into()
    };
    Ok(Some(format!(
        "Put an intact copy back at {}, for example from an earlier backup. Without one: {otherwise}",
        path.display()
    )))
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
        from: from.clone(),
    };
    let db = data.join("core.db");
    {
        let opts = crate::db::DbOptions::core(&from.data_dir);
        let c = crate::db::open_connection(&opts, 2048)?;
        c.execute("VACUUM INTO ?1", [db.to_string_lossy()])
            .context("snapshot core.db")?;
    }
    let (blob_files, mut links) = named_files(&db, from)?;
    // Each file as a recovery bounds it (`archive::Sized`): a blob's gzip form also at its
    // text's size (the row's `size`).
    let mut sized: Vec<archive::Sized> = links
        .iter()
        .map(|l| archive::Sized::plain(&l.rel, l.size))
        .collect();
    // A blob is in the store as its plain file, a feed file's gzip form, or both (`blobs`
    // module docs): each form that is there goes, and one must be.
    for (b3, text, feed_file) in blob_files {
        for form in blob_forms(&from.data_dir, &b3, text, feed_file)? {
            sized.push(archive::Sized {
                rel: form.rel.clone(),
                size: form.size,
                text: form.rel.ends_with(".gz").then_some(text),
            });
            links.push(form);
        }
    }
    linkable(&sized, &archive::Limits::default())?;
    let (mut blobs, mut segments, mut key_files) = (0u64, 0u64, 0u64);
    for Link { rel, src, size, want } in links {
        let dst = data.join(&rel);
        if let Some(p) = dst.parent() {
            ensure_private_dir(p)?;
        }
        link_or_copy(&src, &dst, &rel)?;
        let got = fs::metadata(&dst)?.len();
        if got != size {
            let why = format!("{rel} is {got} bytes; its row says {size}");
            return Err(archive::Damaged::new(&rel, why).into());
        }
        match rel.split('/').next() {
            Some("blobs") => blobs += 1,
            Some("feeds") => segments += 1,
            _ => key_files += 1,
        }
        snap.sources.push(Source {
            rel,
            path: dst,
            size,
            want: Some(want),
        });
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
            want: None,
        });
    }
    sized.extend(files.iter().map(|f| archive::Sized::plain(&f.path, f.size)));
    // Never a backup this release would refuse to recover by its bounds.
    archive::within_limits(&sized, &archive::Limits::default())?;
    let marker: crate::instance::Marker =
        serde_json::from_slice(&fs::read(data.join(crate::instance::MARKER))?)
            .context("the marker is unreadable")?;
    let fingerprint = crate::identity::fingerprint_from_cert_file(&data.join(crate::identity::IDENTITY_DIR))?;
    let lanca = crate::lanca::LanCa::load(&data.join(crate::lanca::LANCA_DIR))?;
    same_lanca_root(&data.join("core.db"), &lanca.fingerprint())?;
    snap.manifest = Manifest {
        format: archive::FORMAT.into(),
        format_version: archive::FORMAT_VERSION,
        created_at: crate::util::ts(
            &from
                .core
                .as_ref()
                .map_or_else(crate::clock::host_now, |s| s.clock.now()),
        ),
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

/// Refuses, before anything is linked, files a recovery would refuse (`archive::within_limits`),
/// with every listed file counted too (the optional ones as if there).
fn linkable(sized: &[archive::Sized], limits: &archive::Limits) -> Result<()> {
    let n = (sized.len() + archive::REQUIRED.len() + archive::OPTIONAL.len()) as u64;
    if n >= limits.entries {
        return Err(anyhow!(
            "the instance holds at least {n} files; a backup holds at most {}",
            limits.entries.saturating_sub(1)
        ));
    }
    archive::within_limits(sized, limits)
}

/// The LAN CA files are the root the snapshot's database holds (none before core's first start).
/// Online, the rotation lock keeps them together; offline, a core stopped during a rotation left
/// them apart until its next start finishes it.
fn same_lanca_root(db: &Path, fingerprint: &str) -> Result<()> {
    let c = rusqlite::Connection::open(db)?;
    let roots = c
        .prepare("SELECT fingerprint FROM lanca_roots")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    if !roots.is_empty() && roots != [fingerprint] {
        return Err(anyhow!(
            "the LAN CA files aren't the root core.db holds, as after a stop during a LAN CA \
             rotation: start core once, so it finishes the rotation, then back up again"
        ));
    }
    Ok(())
}

/// A file the snapshot names.
struct Link {
    /// Its path in the backup.
    rel: String,
    /// Where it is.
    src: PathBuf,
    /// The size its row records (a blob's form: the size it has).
    size: u64,
    /// What it holds by its row.
    want: archive::Want,
}

/// A blob the snapshot names: its hash, its row's size (a feed file's text's), and whether it is a
/// feed file, whose gzip form is enough.
type BlobRow = (String, u64, bool);

/// Clears the snapshot's progress tables ([`CLEARED`], [`RESET`]) and reads what it names: its blobs, and
/// the files of its feed and key-set stores that aren't damaged.
fn named_files(db: &Path, from: &Origin) -> Result<(Vec<BlobRow>, Vec<Link>)> {
    let store_root = &from.store_root;
    let c = rusqlite::Connection::open(db)?;
    for t in CLEARED {
        c.execute(&format!("DELETE FROM \"{t}\""), [])
            .with_context(|| format!("clear {t} in the snapshot"))?;
    }
    for sql in RESET {
        c.execute(sql, [])
            .with_context(|| format!("reset in the snapshot: {sql}"))?;
    }
    // A deleted feed's store that the running core found damaged: nothing rebuilds it, and its row
    // doesn't say so. Any other store's row does once its rebuild starts.
    if let Some(core) = &from.core {
        let reg = core.entries.registry();
        for dir in reg.damaged() {
            if let Some(why) = reg.damage(dir)
                && crate::store::control::store(&c, dir)?.is_some_and(|s| s.closed_run.is_some())
            {
                crate::store::control::set_damaged(&c, dir, Some(&why))?;
            }
        }
    }
    // Blobs no row names: a build's pending ones (registered before their files are written, so
    // a file may not be there yet) and what retention would collect. A recovered instance needs
    // none of them.
    c.execute(
        &format!(
            "DELETE FROM blobs WHERE blake3 IN (SELECT b.blake3 FROM blobs b WHERE {})",
            crate::blobs::unreferenced_sql("b")
        ),
        [],
    )
    .context("drop the blobs nothing names from the snapshot")?;
    // One file, no journal beside it.
    c.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
    // An instance with more files than a backup holds is refused before any is listed: each row
    // names at least one file (a blob up to two, its plain and gzip forms), so the lists are
    // within twice the bound, and `linkable` counts every file before any is linked.
    let files: i64 = c.query_row(
        "SELECT (SELECT count(*) FROM blobs)
              + (SELECT count(*) FROM feed_segments s JOIN feed_store f ON f.dir = s.dir WHERE f.damaged IS NULL)
              + (SELECT coalesce(sum(json_array_length(files_json)), 0) FROM bundle_store WHERE damaged IS NULL)",
        [],
        |r| r.get(0),
    )?;
    let most = archive::Limits::default().entries;
    if crate::util::nonneg(files) >= most {
        return Err(anyhow!(
            "the instance holds {files} files; a backup holds at most {}",
            most.saturating_sub(1)
        ));
    }
    let blobs = c
        .prepare("SELECT blake3, size, kind FROM blobs")?
        .query_map([], |r| {
            let feed_file = crate::blobs::is_text_kind(&r.get::<_, String>(2)?);
            Ok((r.get(0)?, crate::util::nonneg(r.get(1)?), feed_file))
        })?
        .collect::<rusqlite::Result<Vec<BlobRow>>>()?;
    // A damaged store's files may be missing: its row makes the recovered instance rebuild
    // it, as this one does.
    let mut links = c
        .prepare(
            "SELECT s.dir, s.file, s.bytes, s.blake3 FROM feed_segments s JOIN feed_store f ON f.dir = s.dir
             WHERE f.damaged IS NULL",
        )?
        .query_map([], |r| {
            let rel = format!("feeds/{}/{}", r.get::<_, i64>(0)?, r.get::<_, String>(1)?);
            let size = crate::util::nonneg(r.get(2)?);
            Ok(Link {
                src: store_root.join(&rel),
                rel,
                size,
                want: archive::Want {
                    size,
                    blake3: r.get(3)?,
                },
            })
        })?
        .collect::<rusqlite::Result<Vec<Link>>>()?;
    let mut st = c.prepare("SELECT dir, files_json FROM bundle_store WHERE damaged IS NULL")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let dir: i64 = r.get(0)?;
        let files: Vec<crate::store::keys::FileRow> =
            serde_json::from_str(&r.get::<_, String>(1)?).context("a bundle_store row's files")?;
        for f in files {
            let rel = format!("bundles/{dir}/{}", f.file);
            links.push(Link {
                src: store_root.join(&rel),
                size: f.bytes,
                want: archive::Want {
                    size: f.bytes,
                    blake3: digest(&f.blake3).with_context(|| format!("{rel}'s hash in its row"))?,
                },
                rel,
            });
        }
    }
    Ok((blobs, links))
}

/// A BLAKE3 in hex.
fn digest(hex: &str) -> Result<[u8; 32]> {
    Ok(*blake3::Hash::from_hex(hex)?.as_bytes())
}

/// The forms of blob `b3`, whose row's size is `size`, in the store: its plain file, its gzip form,
/// or both. At least one for a feed file; any other blob needs its plain file, which edges are
/// served.
fn blob_forms(data_dir: &Path, b3: &str, size: u64, feed_file: bool) -> Result<Vec<Link>> {
    let want = archive::Want {
        size,
        blake3: digest(b3)?,
    };
    let rel = format!("{}/{}/{b3}", crate::blobs::BLOBS_DIR, b3.get(..2).unwrap_or("xx"));
    let mut found = Vec::new();
    for (rel, p) in [
        (rel.clone(), crate::blobs::path(data_dir, b3)?),
        (format!("{rel}.gz"), crate::blobs::gz_path(data_dir, b3)?),
    ] {
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => found.push(Link {
                rel,
                src: p,
                size: m.len(),
                want,
            }),
            Ok(_) => return Err(anyhow!("{} isn't a file", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("stat {}", p.display())),
        }
    }
    if feed_file && found.is_empty() {
        return Err(Gone(format!("{rel}.gz")).into());
    }
    if !feed_file && !found.iter().any(|f| f.rel == rel) {
        return Err(Gone(rel).into());
    }
    Ok(found)
}

/// Links `src` into the snapshot (a copy on another file system, or where links aren't
/// allowed); a file that has gone is [`Gone`].
fn link_or_copy(src: &Path, dst: &Path, rel: &str) -> Result<()> {
    match fs::hard_link(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Gone(rel.to_string()).into()),
        // Another file system (tests' stores) or no links allowed: a copy.
        Err(_) => match fs::copy(src, dst) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Gone(rel.to_string()).into()),
            Err(e) => Err(e).with_context(|| format!("copy {}", src.display())),
        },
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A backup holds one LAN CA: the files' root must be the one the database holds.
    #[test]
    fn no_backup_is_taken_with_two_lan_cas() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("core.db");
        let mut c = rusqlite::Connection::open(&db).unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        let add = "INSERT INTO lanca_roots(fingerprint, created_at) VALUES (?1, '2026-01-01T00:00:00Z')";
        assert!(same_lanca_root(&db, "a").is_ok(), "none before the first start");
        c.execute(add, ["a"]).unwrap();
        assert!(same_lanca_root(&db, "a").is_ok());
        assert!(same_lanca_root(&db, "b").is_err());
        c.execute(add, ["b"]).unwrap();
        assert!(same_lanca_root(&db, "a").is_err(), "a rotation isn't finished");
    }

    /// Each form of a blob counts, with the listed files always there: an instance at the
    /// bound is refused before anything is linked.
    #[test]
    fn every_blob_form_counts_before_anything_is_linked() {
        let sized: Vec<archive::Sized> = (0..3)
            .flat_map(|i| {
                let rel = format!("blobs/aa/{i:064x}");
                [
                    archive::Sized::plain(&rel, 10),
                    archive::Sized {
                        rel: format!("{rel}.gz"),
                        size: 5,
                        text: Some(10),
                    },
                ]
            })
            .collect();
        let at = (sized.len() + archive::REQUIRED.len() + archive::OPTIONAL.len()) as u64;
        let limits = |entries| archive::Limits {
            entries,
            ..archive::Limits::default()
        };
        let e = linkable(&sized, &limits(at)).unwrap_err();
        assert!(e.to_string().contains(&format!("at least {at} files")), "{e:#}");
        linkable(&sized, &limits(at + 1)).unwrap();
    }

    #[test]
    fn excluded_manifest_describes_browser_lists() {
        assert!(CLEARED.contains(&"browser_lists"));
        assert!(
            EXCLUDED
                .iter()
                .any(|line| line.contains("browser") && line.contains("lists/")),
            "EXCLUDED should describe the generated browser lists under lists/: {EXCLUDED:?}"
        );
    }
}
