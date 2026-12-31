//! Validating a candidate (decision record 0240, Validation): everything is checked before core
//! stops, so a refused backup changes nothing.
//!
//! 1. The archive, as it is unpacked ([`archive::unpack`]): its bounds, each entry's type and
//!    path, duplicates, the manifest's format and schema version, and room on the data disk for
//!    what the manifest says it holds.
//! 2. Each listed file against the manifest's size and BLAKE3.
//! 3. `core.db`, opened defensively: its schema exactly this release's (every table, index and
//!    trigger, so an archive can't bring SQL of its own, not even to `integrity_check`), then
//!    `integrity_check`, then every file the database names (blobs, feed segments, key-set files)
//!    present with the size and hash its row records, and no file it doesn't name.
//! 4. The marker and the manifest name the same instance; core's identity key is its
//!    certificate's and is the one the manifest names; the LAN CA's key is its root's, and that
//!    root is the one `lanca_roots` holds (none in an instance that never started: core records
//!    it at its first start); every stored secret opens with `secrets.key`.
//! 5. The configuration as this release reads it: every module a provider names is in this
//!    build, and no reference dangles.

use std::fs;
use std::path::Path;

use anyhow::Context;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use super::archive::{self, Kind, Limits, Manifest, Refusal, Unpacked, diagnostic_id};

fn invalid(m: impl Into<String>) -> Refusal {
    Refusal::Invalid(super::bound_diagnostic(&m.into()))
}

/// Unpacks `archive_path` into `out` and checks it (module docs); the manifest of an acceptable
/// candidate. `room(n)` fails when `n` more bytes would leave the data disk short of its margin.
pub fn validate(
    archive_path: &Path,
    out: &Path,
    limits: &Limits,
    modules: &crate::modules::Catalogues,
    room: archive::Room<'_>,
) -> Result<Manifest, Refusal> {
    super::remove_any(out)?;
    let index_path = out.with_extension("index.db");
    super::remove_any(&index_path)?;
    let r = validate_in(archive_path, out, &index_path, limits, modules, room);
    #[expect(clippy::let_underscore_must_use, reason = "best-effort removal of scratch")]
    let _ = super::remove_any(&index_path);
    r
}

fn validate_in(
    archive_path: &Path,
    out: &Path,
    index_path: &Path,
    limits: &Limits,
    modules: &crate::modules::Catalogues,
    room: archive::Room<'_>,
) -> Result<Manifest, Refusal> {
    if let Some(p) = out.parent() {
        super::ensure_private_dir(p)?;
    }
    // What was unpacked, by kind: checked against the rows that name each file.
    let index = Connection::open(index_path).context("open the candidate's index")?;
    index
        .execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
             CREATE TABLE files (rel TEXT PRIMARY KEY, kind TEXT NOT NULL, dir INTEGER, name TEXT,
                                 size INTEGER NOT NULL, blake3 BLOB NOT NULL);
             BEGIN;",
        )
        .context("create the candidate's index")?;
    let mut add = |u: &Unpacked| -> Result<(), Refusal> {
        let (kind, dir, name) = match &u.kind {
            Kind::Listed => ("listed", None, None),
            Kind::Blob(b) => ("blob", None, Some(b.as_str())),
            Kind::BlobGz(b) => ("blob_gz", None, Some(b.as_str())),
            Kind::Segment(d, f) => ("segment", Some(*d), Some(f.as_str())),
            Kind::KeySetFile(d, f) => ("key_set_file", Some(*d), Some(f.as_str())),
        };
        let dir = dir.map(crate::util::sat_i64);
        index
            .execute(
                "INSERT INTO files(rel, kind, dir, name, size, blake3) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    u.rel,
                    kind,
                    dir,
                    name,
                    crate::util::sat_i64(u.size),
                    u.blake3.as_slice()
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if f.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    invalid(format!("data/{} is in the backup twice", u.rel))
                }
                e => Refusal::Other(e.into()),
            })?;
        Ok(())
    };
    let manifest = archive::unpack(archive_path, out, limits, &mut *room, &mut add)?;
    index
        .execute_batch("COMMIT; CREATE INDEX files_by_name ON files(kind, name, dir);")
        .context("index the candidate")?;
    let data = out.join(archive::DATA);

    // 2. The listed files.
    for f in &manifest.files {
        let got: Option<(i64, Vec<u8>)> = index
            .query_row(
                "SELECT size, blake3 FROM files WHERE rel = ?1 AND kind = 'listed'",
                [&f.path],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match got {
            Some((size, b3)) if crate::util::nonneg(size) == f.size && hex::encode(&b3) == f.blake3 => {}
            Some(_) => return Err(invalid(format!("data/{} doesn't match the manifest", f.path))),
            None => return Err(invalid(format!("the backup has no data/{}", f.path))),
        }
    }
    let listed: i64 = index.query_row("SELECT count(*) FROM files WHERE kind = 'listed'", [], |r| {
        r.get(0)
    })?;
    if crate::util::nonneg(listed) != manifest.files.len() as u64 {
        return Err(invalid("the backup holds files its manifest doesn't list"));
    }

    // 3. core.db.
    let db = data.join("core.db");
    let mut c = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .context("open the backup's core.db")?;
    c.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .context("open the backup's core.db defensively")?;
    c.execute_batch("PRAGMA trusted_schema = OFF")
        .context("open the backup's core.db defensively")?;
    // The schema first: the integrity check evaluates its CHECK and index expressions, which must
    // be this release's and not the uploader's.
    let earlier = same_schema(&c).map_err(|e| match e {
        Refusal::Other(e) => invalid(format!(
            "the backup's core.db is damaged: {}",
            super::summarize_error(&e)
        )),
        e => e,
    })?;
    let check: Vec<String> = {
        let mut st = c
            .prepare("PRAGMA integrity_check(20)")
            .map_err(|e| invalid(format!("the backup's core.db is damaged: {e}")))?;
        st.query_map([], |r| r.get(0))
            .and_then(|rows| rows.collect::<rusqlite::Result<_>>())
            .map_err(|e| invalid(format!("the backup's core.db is damaged: {e}")))?
    };
    if check != ["ok"] {
        return Err(invalid(format!(
            "the backup's core.db is damaged: {}",
            check.join("; ")
        )));
    }
    if earlier {
        // As `upgrade::begin` counts.
        room(
            std::fs::metadata(&db)
                .context("read the backup's core.db")?
                .len()
                .saturating_mul(3),
        )?;
        crate::db::upgrade::apply(&mut c, &crate::db::schema::CORE).map_err(|e| {
            use rusqlite::ErrorCode::{CannotOpen, DiskFull, SystemIoFailure};
            // A full or failing disk says nothing about the backup.
            let disk = e
                .chain()
                .filter_map(|c| c.downcast_ref::<rusqlite::Error>())
                .filter_map(rusqlite::Error::sqlite_error_code)
                .any(|c| matches!(c, DiskFull | SystemIoFailure | CannotOpen));
            if disk {
                return Refusal::Other(e.context("cannot upgrade the backup's core.db"));
            }
            invalid(format!(
                "the backup's core.db can't be upgraded: {}",
                super::summarize_error(&e)
            ))
        })?;
    }
    index_rows(&c, index_path, limits.entries)?;

    // 4. The instance and its keys.
    check_instance_and_keys(&data, &c, &manifest)?;

    // 5. The configuration.
    let modules = crate::modules::plugins::with_stored(&c, modules, None, crate::clock::host_now())?;
    let (model, unreadable) =
        crate::config::unreadable::collect(|| crate::config::store::load_selected(&c, None, &modules));
    let model = model.map_err(|e| {
        invalid(format!(
            "the backup's configuration doesn't load: {}",
            super::summarize_error(&e)
        ))
    })?;
    let other = manifest.core_version != picket_api::release_version();
    if (earlier || other) && !unreadable.is_empty() {
        return Err(invalid(format!(
            "this release can't read settings of the backup's: {}",
            unreadable.join(", ")
        )));
    }
    let problems: Vec<String> = crate::config::validate::model_issues(&model, crate::clock::host_now())
        .into_iter()
        .filter(|i| {
            i.severity == crate::config::validate::Severity::Error
                && (i.code.starts_with("unknown_")
                    // Core names files after bundle and profile ids.
                    || matches!(i.code.as_str(), "bad_config" | "bad_id" | "bad_profile_id"))
        })
        .take(10)
        .map(|i| {
            // Avoid echoing raw provider config values on `bad_config`; bound `unknown_*` messages.
            if i.code == "bad_config" {
                format!(
                    "{} {}: invalid {}",
                    i.entity,
                    diagnostic_id(&i.id),
                    i.field.as_deref().unwrap_or("configuration")
                )
            } else {
                format!(
                    "{} {}: {}",
                    i.entity,
                    diagnostic_id(&i.id),
                    super::bound_diagnostic_with_limit(&i.message, 160)
                )
            }
        })
        .collect();
    if !problems.is_empty() {
        return Err(invalid(format!(
            "this picket-core can't run the backup's configuration: {}",
            problems.join("; ")
        )));
    }
    drop(c);
    // A single file from here: the start opens it in WAL mode.
    Ok(manifest)
}

/// The database's tables, indexes, triggers and views are exactly those of the release that wrote it: this
/// one, or an earlier one that upgrades start from (`true`). A crafted file can hold objects with
/// expressions of its own, also under a name of SQLite's.
fn same_schema(c: &Connection) -> Result<bool, Refusal> {
    let core = &crate::db::schema::CORE;
    let v = crate::db::schema::user_version(c)?;
    let earlier = core.earlier(v);
    if earlier.is_none() && v != core.version {
        return Err(invalid(format!(
            "the backup's core.db has schema version {v}, which this picket-core can't upgrade to its {}",
            core.version
        )));
    }
    if !crate::db::upgrade::matches(c, earlier.as_ref().unwrap_or(core))? {
        return Err(invalid("the backup's core.db doesn't have its release's schema"));
    }
    Ok(earlier.is_some())
}

/// Every file `core.db` names was unpacked with the size and hash its row records, and nothing
/// else was ([`archive::Kind`]).
fn index_rows(c: &Connection, index_path: &Path, entries: u64) -> Result<(), Refusal> {
    c.execute("ATTACH DATABASE ?1 AS idx", [index_path.to_string_lossy()])?;
    plain_names(c, entries)?;
    let first = |sql: &str| -> Result<Option<String>, Refusal> {
        let mut st = c.prepare(sql)?;
        let mut rows = st.query([])?;
        Ok(match rows.next()? {
            Some(r) => Some(r.get(0)?),
            None => None,
        })
    };
    // Each blob in one form at least (a feed file's gzip form is checked by its text), each form
    // the size the row records.
    if let Some(b) = first(
        "SELECT b.blake3 FROM blobs b
         WHERE NOT EXISTS (SELECT 1 FROM idx.files f WHERE f.kind IN ('blob', 'blob_gz') AND f.name = b.blake3)
            OR EXISTS (SELECT 1 FROM idx.files f WHERE f.kind IN ('blob', 'blob_gz') AND f.name = b.blake3
                       AND f.size != b.size)
         LIMIT 1",
    )? {
        return Err(invalid(format!("the backup lacks blob {}, or holds it at another size", diagnostic_id(&b))));
    }
    // A blob of any kind but a feed file's is kept as its plain file, which edges are served.
    if let Some(b) = first(
        "SELECT b.blake3 FROM blobs b
         WHERE b.kind NOT IN ('download', 'manual_file')
           AND NOT EXISTS (SELECT 1 FROM idx.files f WHERE f.kind = 'blob' AND f.name = b.blake3)
         LIMIT 1",
    )? {
        return Err(invalid(format!(
            "the backup holds blob {} only in its gzip form",
            diagnostic_id(&b)
        )));
    }
    if let Some(f) = first(
        "SELECT f.rel FROM idx.files f LEFT JOIN blobs b ON b.blake3 = f.name
         WHERE f.kind IN ('blob', 'blob_gz') AND b.blake3 IS NULL LIMIT 1",
    )? {
        return Err(invalid(format!(
            "the backup holds data/{f}, which its database doesn't name"
        )));
    }
    if let Some(s) = first(
        "SELECT s.dir || '/' || s.file FROM feed_segments s JOIN feed_store st ON st.dir = s.dir
         LEFT JOIN idx.files f ON f.kind = 'segment' AND f.dir = s.dir AND f.name = s.file
         WHERE st.damaged IS NULL AND (f.rel IS NULL OR f.size != s.bytes OR f.blake3 != s.blake3) LIMIT 1",
    )? {
        return Err(invalid(format!(
            "the backup lacks feed segment {}, or holds another file under its name",
            diagnostic_id(&s)
        )));
    }
    if let Some(f) = first(
        "SELECT f.rel FROM idx.files f
         WHERE f.kind = 'segment' AND NOT EXISTS (
             SELECT 1 FROM feed_segments s JOIN feed_store st ON st.dir = s.dir
             WHERE s.dir = f.dir AND s.file = f.name AND st.damaged IS NULL) LIMIT 1",
    )? {
        return Err(invalid(format!(
            "the backup holds data/{f}, which its database doesn't name"
        )));
    }
    // Key-set files: named in each row's JSON list. The lists are the backup's: in all they may
    // name no more files than it holds (itself within `Limits::entries`), checked as each list is
    // read rather than after.
    let mut named = std::collections::HashSet::new();
    {
        let held: i64 = c.query_row(
            "SELECT count(*) FROM idx.files WHERE kind = 'key_set_file'",
            [],
            |r| r.get(0),
        )?;
        let mut left = crate::util::nonneg(held);
        let mut st = c.prepare("SELECT dir, files_json FROM bundle_store WHERE damaged IS NULL")?;
        let mut rows = st.query([])?;
        let mut look = c.prepare(
            "SELECT size, blake3 FROM idx.files WHERE kind = 'key_set_file' AND dir = ?1 AND name = ?2",
        )?;
        while let Some(r) = rows.next()? {
            let dir: i64 = r.get(0)?;
            let files = key_set_files(&r.get::<_, String>(1)?, &mut left)?;
            for f in files {
                let got: Option<(i64, Vec<u8>)> = look
                    .query_row(params![dir, f.file], |r| Ok((r.get(0)?, r.get(1)?)))
                    .optional()?;
                match got {
                    Some((size, b3))
                        if crate::util::nonneg(size) == f.bytes && hex::encode(&b3) == f.blake3 => {}
                    _ => {
                        return Err(invalid(format!(
                            "the backup lacks key-set file bundles/{dir}/{}, or holds another file under its name",
                            diagnostic_id(&f.file)
                        )));
                    }
                }
                named.insert((dir, f.file));
            }
        }
    }
    let mut st = c.prepare("SELECT dir, name, rel FROM idx.files WHERE kind = 'key_set_file'")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let key: (i64, String) = (r.get(0)?, r.get(1)?);
        if !named.contains(&key) {
            let rel: String = r.get(2)?;
            return Err(invalid(format!(
                "the backup holds data/{rel}, which its database doesn't name"
            )));
        }
    }
    drop(rows);
    drop(st);
    c.execute("DETACH DATABASE idx", [])?;
    Ok(())
}

/// Every file name a store row holds is a plain name, a damaged store's too: a rebuild or repair
/// joins each to its store's directory and unlinks it, while the checks of [`index_rows`] that
/// match names against the unpacked files skip a damaged store's (its files may be missing).
/// So is every browser list's target: a start removes the lists of one that is gone.
/// A damaged key set's lists name at most `entries` files in all, as many as an archive holds.
fn plain_names(c: &Connection, entries: u64) -> Result<(), Refusal> {
    let mut st = c.prepare("SELECT dir, file FROM feed_segments")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let (dir, file): (i64, String) = (r.get(0)?, r.get(1)?);
        if !archive::plain_name(&file) {
            return Err(invalid(format!(
                "the backup's feed store {dir} names a segment \"{}\", which isn't a plain file name",
                diagnostic_id(&file)
            )));
        }
    }
    let mut st = c.prepare("SELECT dir, files_json FROM bundle_store WHERE damaged IS NOT NULL")?;
    let mut rows = st.query([])?;
    let mut left = entries;
    while let Some(r) = rows.next()? {
        let dir: i64 = r.get(0)?;
        let files = key_set_files(&r.get::<_, String>(1)?, &mut left)?;
        if let Some(f) = files.iter().find(|f| !archive::plain_name(&f.file)) {
            return Err(invalid(format!(
                "the backup's key set {dir} names a file \"{}\", which isn't a plain file name",
                diagnostic_id(&f.file)
            )));
        }
    }
    // Core's own backups leave this table empty.
    let mut st = c.prepare("SELECT target FROM browser_lists")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let target: String = r.get(0)?;
        if !archive::plain_name(&target) {
            return Err(invalid(format!(
                "the backup names a browser list \"{}\", which isn't a plain file name",
                diagnostic_id(&target)
            )));
        }
    }
    Ok(())
}

fn check_instance_and_keys(data: &Path, c: &Connection, manifest: &Manifest) -> Result<(), Refusal> {
    let marker: crate::instance::Marker =
        serde_json::from_slice(&fs::read(data.join(crate::instance::MARKER))?).map_err(|e| {
            invalid(format!(
                "the backup's marker is unreadable: {}",
                super::json_error(&e)
            ))
        })?;
    if marker.format < 1
        || !archive::valid_instance_id(&marker.instance_id)
        || marker.instance_id != manifest.instance_id
    {
        return Err(invalid(
            "the backup's marker doesn't name the instance its manifest names",
        ));
    }
    if !archive::valid_timestamp(&marker.created_at) {
        return Err(invalid("the backup's marker has an invalid created_at timestamp"));
    }
    if let Some(why) = crate::instance::unsupported_release(&marker.confirmed_release) {
        return Err(invalid(format!("the backup's {why}")));
    }
    let identity =
        crate::identity::Identity::load(&data.join(crate::identity::IDENTITY_DIR)).map_err(|e| {
            invalid(format!(
                "the backup's identity is unusable: {}",
                super::summarize_error(&e)
            ))
        })?;
    if identity.fingerprint != manifest.fingerprint {
        return Err(invalid("the backup's identity isn't the one its manifest names"));
    }
    let lanca = crate::lanca::LanCa::load(&data.join(crate::lanca::LANCA_DIR)).map_err(|e| {
        invalid(format!(
            "the backup's LAN CA is unusable: {}",
            super::summarize_error(&e)
        ))
    })?;
    let roots: Vec<String> = {
        let mut st = c.prepare("SELECT fingerprint FROM lanca_roots")?;
        st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
    };
    if lanca.fingerprint() != manifest.lanca_fingerprint {
        return Err(invalid("the backup's LAN CA isn't the one its manifest names"));
    }
    if !roots.is_empty() && roots != [lanca.fingerprint()] {
        return Err(invalid(
            "the backup's LAN CA files aren't the root its database holds",
        ));
    }
    let key = crate::config::SecretsKey::load(data).map_err(|e| {
        invalid(format!(
            "the backup's secrets.key is unusable: {}",
            super::summarize_error(&e)
        ))
    })?;
    // Bound both kinds of secret before reading the blob. Both tables require value_enc,
    // so a NULL value here means it exceeded the limit including sealing overhead.
    let max = i64::try_from(crate::config::secrets::MAX_SECRET_LEN + 1 + 24 + 16).unwrap_or(i64::MAX);
    let mut st = c.prepare(
        "SELECT NULL, name, CASE WHEN length(value_enc) <= ?1 THEN value_enc END FROM secrets
         UNION ALL
         SELECT provider_id, name, CASE WHEN length(value_enc) <= ?1 THEN value_enc END FROM provider_secrets",
    )?;
    let mut rows = st.query([max])?;
    while let Some(r) = rows.next()? {
        let provider: Option<String> = r.get(0)?;
        let name: String = r.get(1)?;
        let label = || match &provider {
            Some(id) => format!("provider {} secret {}", diagnostic_id(id), diagnostic_id(&name)),
            None => format!("secret {}", diagnostic_id(&name)),
        };
        let Some(stored) = r.get::<_, Option<Vec<u8>>>(2)? else {
            return Err(invalid(format!(
                "the backup's {} is larger than core stores one",
                label()
            )));
        };
        match &provider {
            Some(id) => crate::config::secrets::open_provider(key.as_ref(), id, &name, &stored),
            None => crate::config::secrets::open(key.as_ref(), &name, &stored),
        }
        .map_err(|_| {
            invalid(format!(
                "the backup's {} doesn't open with its secrets.key",
                label()
            ))
        })?;
    }
    Ok(())
}

/// A `bundle_store` row's file list, refused once it holds more than `left` files (`left` then
/// counts down by those it holds).
fn key_set_files(json: &str, left: &mut u64) -> Result<Vec<crate::store::keys::FileRow>, Refusal> {
    use serde::de::{DeserializeSeed, Error, SeqAccess, Visitor};
    struct Bounded<'a> {
        left: &'a mut u64,
        too_many: &'a mut bool,
    }
    impl<'de> DeserializeSeed<'de> for Bounded<'_> {
        type Value = Vec<crate::store::keys::FileRow>;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_seq(self)
        }
    }
    impl<'de> Visitor<'de> for Bounded<'_> {
        type Value = Vec<crate::store::keys::FileRow>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a list of key-set files")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut files = Vec::new();
            while let Some(f) = seq.next_element()? {
                if *self.left == 0 {
                    *self.too_many = true;
                    return Err(A::Error::custom(
                        "it names more key-set files than the backup holds",
                    ));
                }
                *self.left -= 1;
                files.push(f);
            }
            Ok(files)
        }
    }
    let mut too_many = false;
    let mut de = serde_json::Deserializer::from_str(json);
    let parsed = Bounded {
        left,
        too_many: &mut too_many,
    }
    .deserialize(&mut de)
    .and_then(|files| {
        de.end()?;
        Ok(files)
    });
    parsed.map_err(|e| {
        if too_many {
            invalid(
                "a bundle_store row of the backup is unreadable: it names more key-set files than the backup holds",
            )
        } else {
            invalid(format!(
                "a bundle_store row of the backup is unreadable: {}",
                super::json_error(&e)
            ))
        }
    })
}

impl From<rusqlite::Error> for Refusal {
    fn from(e: rusqlite::Error) -> Self {
        Refusal::Other(e.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every object but SQLite's own is compared: one whose name only looks like SQLite's (a
    /// trigger named `sqliteXtrigger`) is refused.
    #[test]
    fn an_extra_object_is_refused_whatever_its_name() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        same_schema(&c).unwrap();
        c.execute_batch("CREATE TRIGGER sqliteXtrigger AFTER INSERT ON ui_account BEGIN SELECT 1; END;")
            .unwrap();
        assert!(matches!(same_schema(&c), Err(Refusal::Invalid(_))));
    }

    /// A row of the index that can't be read says nothing about the backup; one that isn't there, or
    /// holds something else, does.
    #[test]
    fn a_key_set_file_that_cannot_be_looked_up_is_no_verdict_on_the_backup() {
        let d = tempfile::tempdir().unwrap();
        let file = crate::store::keys::FileRow {
            file: "f".into(),
            kind: "names".into(),
            bytes: 1,
            records: 1,
            blake3: "00".into(),
            checked_at: None,
        };
        for (n, size, name, invalid) in [
            (0, "1", "f", None),
            (1, "2", "f", Some(true)),
            (2, "1", "another", Some(true)),
            (3, "'x'", "f", Some(false)),
        ] {
            let index = d.path().join(format!("{n}"));
            Connection::open(&index)
                .unwrap()
                .execute_batch(&format!(
                    "CREATE TABLE files (rel TEXT PRIMARY KEY, kind TEXT NOT NULL, dir INTEGER, name TEXT,
                                         size INTEGER NOT NULL, blake3 BLOB NOT NULL);
                     INSERT INTO files VALUES ('bundles/1/f', 'key_set_file', 1, '{name}', {size}, x'00');"
                ))
                .unwrap();
            let mut c = Connection::open_in_memory().unwrap();
            crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
            c.execute(
                "INSERT INTO bundle_store(bundle_id, dir, files_json) VALUES ('b', 1, ?1)",
                [serde_json::to_string(&[&file]).unwrap()],
            )
            .unwrap();
            let got = match index_rows(&c, &index, 10) {
                Ok(()) => None,
                Err(Refusal::Invalid(_)) => Some(true),
                Err(_) => Some(false),
            };
            assert_eq!(got, invalid, "size {size}, name {name}");
        }
    }
}
