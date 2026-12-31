//! Upgrades of `core.db` and `metrics.db` from the schemas of supported releases
//! (docs/decisions/0250-production-upgrades.md).
//!
//! [`Schema::steps`] of [`super::schema::CORE`] and [`super::schema::METRICS`] has one [`Step`] for each *released* schema that differs from the
//! next one, oldest first. A step holds the whole schema of its release and leads to the next step's, the
//! last one to today's. So a schema change after a release extends the last step, and starts a
//! new one if there is none from that release's schema yet. Once a release has the schema a step leads to,
//! the step is finished: the next change starts a new one, whose `schema` is this release's.
//!
//! **A step says only what can't be told from the two schemas**: tables and columns that are dropped, and
//! the value of a column that is new without a default (`NULL` too), was renamed, or changes its meaning.
//! Rows that move to another table are [`Step::data`]'s: until it has run, a dropped table is still there,
//! and a changed one's old form is `upgrade_old_<name>`. [`apply`] does
//! the rest: it makes new tables, copies each changed one into its new form, and builds indexes, views and
//! triggers anew. It refuses a step that leaves out one of those things. Afterwards the definitions are the
//! new schema's letter for letter, which a backup's check requires (`recovery::candidate`). `ALTER TABLE …
//! ADD COLUMN` would leave other text behind.
//!
//! **A stored value that changes its form** (a renamed enum value, a field of a JSON column or a setting)
//! needs a new schema version and a step too, though no table changes. [`Step::data`] works on plain JSON
//! and SQL: with today's types, an old step would change its meaning with them.
//!
//! An upgrade runs only in an open trial (`recovery::upgrade`), whose snapshot a failure goes back to.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, Transaction};

use super::schema::Schema;

/// The way from one released schema to the next.
#[derive(Clone, Copy, Debug)]
pub struct Step {
    /// The released schema: its version, and its text as that release had it.
    pub version: u32,
    pub sql: &'static str,
    /// Changed tables with something to say about them.
    pub tables: &'static [Table],
    /// Tables that are gone, with their rows.
    pub dropped: &'static [&'static str],
    /// What is left to do once every table has its new form, before the old ones go.
    pub data: fn(&Transaction<'_>) -> Result<()>,
}

/// What a step does to the columns of one table.
#[derive(Clone, Copy, Debug)]
pub struct Table {
    pub name: &'static str,
    /// Columns and what they get, as SQL over a row of the old table: `("new_name", "old_name")`.
    pub set: &'static [(&'static str, &'static str)],
    /// Old columns whose values go. A renamed column's old name is one.
    pub dropped: &'static [&'static str],
}

impl Schema {
    /// The released schema of `version`, if an upgrade starts from it.
    pub fn earlier(&self, version: u32) -> Option<Schema> {
        let step = self.steps.iter().find(|s| s.version == version)?;
        Some(Schema {
            name: self.name,
            version,
            sql: step.sql,
            steps: &[],
        })
    }
}

/// Brings the database behind `c` from a released schema to `target`, in one transaction.
pub fn apply(c: &mut Connection, target: &Schema) -> Result<()> {
    let found = super::schema::user_version(c)?;
    let Some(first) = target.steps.iter().position(|s| s.version == found) else {
        bail!("no upgrade starts from schema {found}");
    };
    let steps = target.steps.get(first..).unwrap_or_default();
    // Not inside a transaction, where the first has no effect. With them, renaming a table leaves the text
    // of others alone, and dropping one deletes no rows that refer to it.
    c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON;")?;
    let r = (|| {
        let tx = c.transaction()?;
        for (i, step) in steps.iter().enumerate() {
            let from = target.earlier(step.version).context("no such step")?;
            let next = steps
                .get(i + 1)
                .and_then(|s| target.earlier(s.version))
                .unwrap_or(*target);
            one(&tx, step, &from, &next).with_context(|| {
                format!("{} from schema {} to {}", target.name, from.version, next.version)
            })?;
        }
        tx.commit()?;
        Ok(())
    })();
    c.execute_batch("PRAGMA legacy_alter_table = OFF")?;
    r
}

/// Whether the database has exactly the tables, indexes, triggers and views of `schema`. Every row counts,
/// SQLite's own included: those that creating the schema makes, and the statistics tables once `ANALYZE` ran.
pub fn matches(c: &Connection, schema: &Schema) -> Result<bool> {
    let mut want = Connection::open_in_memory().context("an in-memory database")?;
    super::schema::create(&mut want, schema)?;
    let got = objects(c)?;
    if got == objects(&want)? {
        return Ok(true);
    }
    want.execute_batch("ANALYZE")?;
    Ok(got == objects(&want)?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Object {
    kind: String,
    name: String,
    table: String,
    sql: Option<String>,
}

fn objects(c: &Connection) -> rusqlite::Result<Vec<Object>> {
    let mut st = c.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")?;
    st.query_map([], |r| {
        Ok(Object {
            kind: r.get(0)?,
            name: r.get(1)?,
            table: r.get(2)?,
            sql: r.get(3)?,
        })
    })?
    .collect()
}

/// What the old form of a changed table is called until the step's end.
const OLD: &str = "upgrade_old_";

fn one(tx: &Transaction<'_>, step: &Step, from: &Schema, next: &Schema) -> Result<()> {
    ensure!(
        matches(tx, from)?,
        "the database doesn't have that release's schema"
    );
    let mut fresh = Connection::open_in_memory().context("an in-memory database")?;
    super::schema::create(&mut fresh, next)?;
    let want = objects(&fresh)?;
    let tables = |all: &[Object]| -> BTreeMap<String, String> {
        all.iter()
            .filter(|o| o.kind == "table" && !o.name.starts_with("sqlite_"))
            .filter_map(|o| Some((o.name.clone(), o.sql.clone()?)))
            .collect()
    };
    let (old, new) = (tables(&objects(tx)?), tables(&want));

    for name in step.dropped {
        ensure!(
            old.contains_key(*name) && !new.contains_key(*name),
            "{name} isn't a table that goes"
        );
    }
    for name in old.keys().filter(|n| !new.contains_key(*n)) {
        ensure!(
            step.dropped.contains(&name.as_str()),
            "the step doesn't say what becomes of the table {name}"
        );
    }
    for t in step.tables {
        ensure!(
            old.contains_key(t.name) && new.contains_key(t.name),
            "{} isn't in both schemas",
            t.name
        );
    }

    // They come back at the end. A view or trigger over a table that is being replaced would be in the way,
    // and an index keeps its name while it moves with the old table.
    for o in objects(tx)?
        .iter()
        .filter(|o| o.kind != "table" && o.sql.is_some())
    {
        let same = o.kind == "index" && want.contains(o) && old.get(&o.table) == new.get(&o.table);
        if !same || changes(step, &o.table) {
            tx.execute_batch(&format!("DROP {} {}", o.kind, quoted(&o.name)))?;
        }
    }
    let mut leftover: Vec<String> = step.dropped.iter().map(|n| (*n).to_owned()).collect();
    for (name, sql) in &new {
        match old.get(name) {
            None => tx
                .execute_batch(sql)
                .with_context(|| format!("make the table {name}"))?,
            Some(before) if before == sql && !changes(step, name) => {}
            Some(_) => {
                let says = step.tables.iter().find(|t| t.name == name);
                leftover.push(replace(tx, name, sql, says).with_context(|| format!("the table {name}"))?);
            }
        }
    }
    (step.data)(tx).context("the step's own changes")?;
    for name in leftover {
        tx.execute_batch(&format!("DROP TABLE {}", quoted(&name)))?;
    }
    let have = objects(tx)?;
    // Views last: SQLite checks a trigger's table, not a view's.
    for kind in ["index", "view", "trigger"] {
        for o in want.iter().filter(|o| o.kind == kind && !have.contains(o)) {
            if let Some(sql) = &o.sql {
                tx.execute_batch(sql)
                    .with_context(|| format!("make the {kind} {}", o.name))?;
            }
        }
    }
    tx.pragma_update(None, "user_version", next.version)?;
    ensure!(matches(tx, next)?, "the result isn't the new schema");
    Ok(())
}

fn changes(step: &Step, table: &str) -> bool {
    step.tables.iter().any(|t| t.name == table)
}

/// Moves the table's rows into its new form. The old table steps aside, so that the new one is made with the
/// schema's own text: SQLite would write another one when a table takes its name by a rename. Returns the old
/// one's name.
fn replace(tx: &Transaction<'_>, name: &str, sql: &str, says: Option<&Table>) -> Result<String> {
    let (set, dropped) = says.map_or((&[][..], &[][..]), |t| (t.set, t.dropped));
    let before = columns(tx, name)?;
    let last_id = sequence(tx, name)?;
    let old = format!("{OLD}{name}");
    tx.execute_batch(&format!(
        "ALTER TABLE {} RENAME TO {}",
        quoted(name),
        quoted(&old)
    ))?;
    tx.execute_batch(sql)?;
    let after = columns(tx, name)?;

    for (column, _) in set {
        ensure!(
            after.iter().any(|c| c.name == *column),
            "it has no column {column} to set"
        );
    }
    for column in dropped {
        ensure!(
            before.iter().any(|c| c.name == *column),
            "it had no column {column} to drop"
        );
        let kept = after.iter().any(|c| c.name == *column) && !set.iter().any(|(c, _)| c == column);
        ensure!(!kept, "it still has the column {column}");
    }
    for c in &before {
        let known = after.iter().any(|a| a.name == c.name) || dropped.contains(&c.name.as_str());
        ensure!(
            known,
            "the step doesn't say what becomes of the column {}",
            c.name
        );
    }
    let (mut into, mut from) = (Vec::new(), Vec::new());
    // The row ids too, where no column of the new form has them.
    if has_rowid(tx, name)? && !rowid_column(&after) && has_rowid(tx, &old)? {
        into.push("rowid".to_owned());
        from.push("rowid".to_owned());
    }
    for c in &after {
        let value = match set.iter().find(|(column, _)| *column == c.name) {
            Some((_, value)) => (*value).to_owned(),
            None if before.iter().any(|b| b.name == c.name) => quoted(&c.name),
            None => {
                ensure!(
                    c.default,
                    "the step doesn't say what the new column {} gets",
                    c.name
                );
                continue;
            }
        };
        into.push(quoted(&c.name));
        from.push(value);
    }
    let rows = tx.execute(
        &format!(
            // Whatever the new form's own ON CONFLICT says: no row goes missing here.
            "INSERT OR ABORT INTO {}({}) SELECT {} FROM {}",
            quoted(name),
            into.join(", "),
            from.join(", "),
            quoted(&old)
        ),
        [],
    )?;
    tracing::info!(table = name, rows, "copied into its new form");
    // An id that was given out isn't given out again, also if its row is gone.
    if let Some(last) = last_id
        && sequence(tx, name)? != Some(last)
        && autoincrement(sql)
    {
        tx.execute("DELETE FROM sqlite_sequence WHERE name = ?1", [name])?;
        tx.execute(
            "INSERT INTO sqlite_sequence(name, seq) VALUES (?1, ?2)",
            (name, last),
        )?;
    }
    Ok(old)
}

struct Column {
    name: String,
    default: bool,
    key: bool,
    integer: bool,
}

fn columns(c: &Connection, table: &str) -> rusqlite::Result<Vec<Column>> {
    let mut st = c.prepare("SELECT name, dflt_value IS NOT NULL, pk, type FROM pragma_table_info(?1)")?;
    st.query_map([table], |r| {
        let key: i64 = r.get(2)?;
        Ok(Column {
            name: r.get(0)?,
            default: r.get(1)?,
            key: key > 0,
            integer: r.get::<_, String>(3)?.eq_ignore_ascii_case("integer"),
        })
    })?
    .collect()
}

fn has_rowid(c: &Connection, table: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT NOT wr FROM pragma_table_list(?1) WHERE schema = 'main'",
        [table],
        |r| r.get(0),
    )
}

/// Whether one of the columns is another name for the row id.
fn rowid_column(columns: &[Column]) -> bool {
    let mut keys = columns.iter().filter(|c| c.key);
    matches!((keys.next(), keys.next()), (Some(k), None) if k.integer)
}

fn autoincrement(sql: &str) -> bool {
    sql.to_ascii_uppercase().contains("AUTOINCREMENT")
}

/// The last id an `AUTOINCREMENT` table gave out.
fn sequence(c: &Connection, table: &str) -> Result<Option<i64>> {
    use rusqlite::OptionalExtension;
    let any: bool = c.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'sqlite_sequence')",
        [],
        |r| r.get(0),
    )?;
    if !any {
        return Ok(None);
    }
    Ok(
        c.query_row("SELECT seq FROM sqlite_sequence WHERE name = ?1", [table], |r| {
            r.get(0)
        })
        .optional()?,
    )
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "
CREATE TABLE lists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    mode TEXT NOT NULL,
    token INTEGER NOT NULL DEFAULT (random()),
    gone TEXT
) STRICT;
CREATE TABLE entries (list_id INTEGER NOT NULL REFERENCES lists(id) ON DELETE CASCADE, value TEXT) STRICT;
CREATE TABLE plain (value TEXT) STRICT;
CREATE TABLE keyed (k TEXT PRIMARY KEY, v TEXT) STRICT, WITHOUT ROWID;
CREATE TABLE left_behind (x TEXT) STRICT;
CREATE INDEX lists_by_mode ON lists(mode);
CREATE INDEX entries_by_value ON entries(value);
CREATE VIEW blocked AS SELECT name FROM lists WHERE mode = 'block';
CREATE TRIGGER entry_added AFTER INSERT ON entries BEGIN UPDATE plain SET value = 'touched'; END;
";
    /// `lists` loses `gone`, renames `mode` and gets two columns; `keyed` gets one with a default; the view
    /// follows; `settings` is new and `left_behind` gone.
    const TWO: &str = "
CREATE TABLE lists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- What it does.
    purpose TEXT NOT NULL,
    name TEXT NOT NULL UNIQUE,
    token INTEGER NOT NULL DEFAULT (random()),
    length INTEGER NOT NULL,
    note TEXT
) STRICT;
CREATE TABLE entries (list_id INTEGER NOT NULL REFERENCES lists(id) ON DELETE CASCADE, value TEXT) STRICT;
CREATE TABLE plain (value TEXT, extra INTEGER NOT NULL DEFAULT 7) STRICT;
CREATE TABLE keyed (k TEXT PRIMARY KEY, v TEXT) STRICT, WITHOUT ROWID;
CREATE TABLE settings (json TEXT NOT NULL) STRICT;
CREATE INDEX lists_by_purpose ON lists(purpose);
CREATE INDEX entries_by_value ON entries(value);
CREATE VIEW blocked AS SELECT name FROM lists WHERE purpose = 'deny';
CREATE TRIGGER entry_added AFTER INSERT ON entries BEGIN UPDATE plain SET value = 'touched'; END;
";
    const THREE: &str = "
CREATE TABLE lists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- What it does.
    purpose TEXT NOT NULL,
    name TEXT NOT NULL UNIQUE,
    token INTEGER NOT NULL DEFAULT (random()),
    length INTEGER NOT NULL,
    note TEXT
) STRICT;
CREATE TABLE settings (json TEXT NOT NULL) STRICT;
";

    fn nothing(_: &Transaction<'_>) -> Result<()> {
        Ok(())
    }

    const FROM_ONE: Step = Step {
        version: 1,
        sql: ONE,
        tables: &[Table {
            name: "lists",
            set: &[
                ("purpose", "CASE mode WHEN 'block' THEN 'deny' ELSE mode END"),
                ("length", "length(name)"),
                ("note", "NULL"),
            ],
            dropped: &["mode", "gone"],
        }],
        dropped: &["left_behind"],
        data: |tx| {
            // Rows move here from a table that goes and from a column that goes.
            tx.execute_batch(
                "INSERT INTO settings SELECT json_object('x', x) FROM left_behind;
                 INSERT INTO settings SELECT json_object('gone', gone) FROM upgrade_old_lists WHERE gone NOT NULL;",
            )?;
            Ok(())
        },
    };
    const FROM_TWO: Step = Step {
        version: 2,
        sql: TWO,
        tables: &[],
        dropped: &["entries", "plain", "keyed"],
        data: nothing,
    };

    fn schema(version: u32, sql: &'static str, steps: &'static [Step]) -> Schema {
        Schema {
            name: "test.db",
            version,
            sql,
            steps,
        }
    }

    fn filled() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        // As core opens its own.
        c.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        super::super::schema::create(&mut c, &schema(1, ONE, &[])).unwrap();
        c.execute_batch(
            "INSERT INTO lists(id, name, mode, token, gone) VALUES
                 (1, 'ads', 'block', 11, 'x'), (4, 'work', 'allow', 44, NULL), (9, 'last', 'block', 99, NULL);
             DELETE FROM lists WHERE id = 9;
             INSERT INTO plain(rowid, value) VALUES (3, 'three'), (70, 'seventy');
             INSERT INTO entries(rowid, list_id, value) VALUES (5, 1, 'ads.example'), (6, 4, 'work.example');
             UPDATE plain SET value = 'v' || rowid;
             INSERT INTO keyed VALUES ('a', 'b');
             INSERT INTO left_behind VALUES ('y');
             ANALYZE;",
        )
        .unwrap();
        c
    }

    fn rows(c: &Connection, sql: &str) -> Vec<String> {
        let mut st = c.prepare(sql).unwrap();
        let n = st.column_count();
        st.query_map([], |r| {
            (0..n)
                .map(|i| Ok(format!("{:?}", r.get::<_, rusqlite::types::Value>(i)?)))
                .collect::<rusqlite::Result<Vec<_>>>()
                .map(|v| v.join(" "))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
    }

    #[test]
    fn a_step_keeps_the_rows_their_ids_and_the_schemas_own_text() {
        let two = schema(2, TWO, &[FROM_ONE]);
        let mut c = filled();
        let untouched = [
            "SELECT rowid, * FROM entries",
            "SELECT * FROM keyed",
            "SELECT rowid, value FROM plain",
        ];
        let before = untouched.map(|q| rows(&c, q));
        apply(&mut c, &two).unwrap();

        assert!(matches(&c, &two).unwrap());
        assert_eq!(super::super::schema::user_version(&c).unwrap(), 2);
        assert_eq!(
            untouched.map(|q| rows(&c, q)),
            before,
            "the trigger didn't run either"
        );
        assert_eq!(
            rows(&c, "SELECT id, purpose, name, token, length, note FROM lists"),
            [
                "Integer(1) Text(\"deny\") Text(\"ads\") Integer(11) Integer(3) Null",
                "Integer(4) Text(\"allow\") Text(\"work\") Integer(44) Integer(4) Null"
            ]
        );
        assert_eq!(rows(&c, "SELECT DISTINCT extra FROM plain"), ["Integer(7)"]);
        assert_eq!(rows(&c, "SELECT * FROM blocked"), ["Text(\"ads\")"]);
        assert_eq!(
            rows(&c, "SELECT json FROM settings"),
            [r#"Text("{\"x\":\"y\"}")"#, r#"Text("{\"gone\":\"x\"}")"#]
        );
        assert!(rows(&c, "PRAGMA foreign_key_check").is_empty());
        // 9 was given out before.
        c.execute(
            "INSERT INTO lists(purpose, name, length) VALUES ('deny', 'new', 3)",
            [],
        )
        .unwrap();
        assert_eq!(c.last_insert_rowid(), 10);
        // The pragma is back to SQLite's default, and a second run finds nothing to start from.
        assert_eq!(rows(&c, "PRAGMA legacy_alter_table"), ["Integer(0)"]);
        assert!(apply(&mut c, &two).is_err());
    }

    #[test]
    fn steps_run_one_after_the_other() {
        let three = schema(3, THREE, &[FROM_ONE, FROM_TWO]);
        let mut from_one = filled();
        apply(&mut from_one, &three).unwrap();
        let mut from_two = filled();
        apply(&mut from_two, &schema(2, TWO, &[FROM_ONE])).unwrap();
        apply(&mut from_two, &three).unwrap();
        for c in [&from_one, &from_two] {
            assert!(matches(c, &three).unwrap());
            assert_eq!(
                rows(c, "SELECT count(*), sum(token) FROM lists"),
                ["Integer(2) Integer(55)"]
            );
        }
    }

    /// A step can give a table's rows new values though its form stays.
    #[test]
    fn a_table_that_keeps_its_form_gets_the_steps_values() {
        const SQL: &str = "CREATE TABLE t (n INTEGER, v TEXT) STRICT; CREATE INDEX t_by_v ON t(v);
            CREATE TABLE one (n INTEGER) STRICT;";
        const STEP: Step = Step {
            version: 1,
            sql: SQL,
            tables: &[
                Table {
                    name: "t",
                    set: &[("v", "upper(v)")],
                    dropped: &[],
                },
                Table {
                    name: "one",
                    set: &[("n", "n + 1")],
                    dropped: &[],
                },
            ],
            dropped: &[],
            data: nothing,
        };
        let mut c = Connection::open_in_memory().unwrap();
        super::super::schema::create(&mut c, &schema(1, SQL, &[])).unwrap();
        c.execute_batch("INSERT INTO t VALUES (1, 'a'); INSERT INTO one(rowid, n) VALUES (70, 5)")
            .unwrap();
        apply(&mut c, &schema(2, SQL, &[STEP])).unwrap();
        assert_eq!(rows(&c, "SELECT n, v FROM t"), ["Integer(1) Text(\"A\")"]);
        assert_eq!(rows(&c, "SELECT rowid, n FROM one"), ["Integer(70) Integer(6)"]);
    }

    /// `data` may look for a row by the id it had, whatever holds that id in the new form.
    #[test]
    fn a_key_that_stops_being_the_row_id_leaves_it_alone() {
        const OLD_FORM: &str = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT) STRICT;";
        const NEW_FORM: &str = "CREATE TABLE t (id INT PRIMARY KEY, v TEXT) STRICT;";
        const STEP: Step = Step {
            version: 1,
            sql: OLD_FORM,
            tables: &[],
            dropped: &[],
            data: nothing,
        };
        let mut c = Connection::open_in_memory().unwrap();
        super::super::schema::create(&mut c, &schema(1, OLD_FORM, &[])).unwrap();
        c.execute_batch("INSERT INTO t VALUES (3, 'three'), (70, 'seventy')")
            .unwrap();
        apply(&mut c, &schema(2, NEW_FORM, &[STEP])).unwrap();
        assert_eq!(
            rows(&c, "SELECT rowid, id FROM t ORDER BY rowid"),
            ["Integer(3) Integer(3)", "Integer(70) Integer(70)"]
        );
    }

    #[test]
    fn a_new_constraint_that_rows_break_is_an_error_whatever_it_does_on_conflict() {
        const OLD_FORM: &str = "CREATE TABLE t (v TEXT) STRICT;";
        const STEP: Step = Step {
            version: 1,
            sql: OLD_FORM,
            tables: &[],
            dropped: &[],
            data: nothing,
        };
        for new in [
            "CREATE TABLE t (v TEXT UNIQUE ON CONFLICT IGNORE) STRICT;",
            "CREATE TABLE t (v TEXT UNIQUE ON CONFLICT REPLACE) STRICT;",
        ] {
            let mut c = Connection::open_in_memory().unwrap();
            super::super::schema::create(&mut c, &schema(1, OLD_FORM, &[])).unwrap();
            c.execute_batch("INSERT INTO t VALUES ('same'), ('same')")
                .unwrap();
            assert!(apply(&mut c, &schema(2, new, &[STEP])).is_err(), "{new}");
            assert_eq!(rows(&c, "SELECT count(*) FROM t"), ["Integer(2)"]);
        }
    }

    /// What a step leaves out is an error, not lost data, and an error leaves the database as it was.
    #[test]
    fn an_incomplete_step_changes_nothing() {
        const LISTS: Table = FROM_ONE.tables[0];
        const fn with(tables: &'static [Table], dropped: &'static [&'static str]) -> Step {
            Step {
                tables,
                dropped,
                ..FROM_ONE
            }
        }
        const CASES: &[(&[Step], &str)] = &[
            (
                &[with(FROM_ONE.tables, &[])],
                "what becomes of the table left_behind",
            ),
            (&[with(&[], FROM_ONE.dropped)], "what becomes of the column mode"),
            (
                &[with(
                    &[Table {
                        dropped: &["mode"],
                        ..LISTS
                    }],
                    FROM_ONE.dropped,
                )],
                "what becomes of the column gone",
            ),
            (
                &[with(
                    &[Table {
                        set: &[("purpose", "mode"), ("length", "1")],
                        ..LISTS
                    }],
                    FROM_ONE.dropped,
                )],
                "what the new column note gets",
            ),
            (
                &[with(
                    &[Table {
                        set: &[("purpose", "mode")],
                        ..LISTS
                    }],
                    FROM_ONE.dropped,
                )],
                "what the new column length gets",
            ),
            (
                &[with(
                    &[Table {
                        dropped: &["mode", "gone", "name"],
                        ..LISTS
                    }],
                    FROM_ONE.dropped,
                )],
                "still has the column name",
            ),
            (
                &[with(FROM_ONE.tables, &["left_behind", "plain"])],
                "plain isn't a table that goes",
            ),
            (
                &[Step {
                    data: |tx| Ok(tx.execute_batch("CREATE TABLE surplus (x) ")?),
                    ..FROM_ONE
                }],
                "isn't the new schema",
            ),
        ];
        for (steps, why) in CASES {
            let mut c = filled();
            let before = rows(&c, "SELECT * FROM lists");
            let e = format!("{:#}", apply(&mut c, &schema(2, TWO, steps)).unwrap_err());
            assert!(e.contains(why), "{why}: {e}");
            assert!(matches(&c, &schema(1, ONE, &[])).unwrap(), "{why}");
            assert_eq!(rows(&c, "SELECT * FROM lists"), before);
        }
    }

    #[test]
    fn a_database_that_isnt_the_releases_is_refused() {
        let mut c = filled();
        c.execute_batch("CREATE TABLE sneaked_in (x)").unwrap();
        let e = apply(&mut c, &schema(2, TWO, &[FROM_ONE])).unwrap_err();
        assert!(
            format!("{e:#}").contains("doesn't have that release's schema"),
            "{e:#}"
        );
    }

    /// Names that wait for a lookup keep their row and its times, whatever they wait for. The step takes a
    /// column and an index from their table.
    // until-floor: 1.0.5
    #[test]
    fn names_that_wait_for_a_lookup_stay() {
        let core = &super::super::schema::CORE;
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        super::super::schema::create(&mut c, &core.earlier(120).unwrap()).unwrap();
        c.execute_batch(
            r#"INSERT INTO lookup_queue(provider_id, name, reason, first_seen, attempts, next_at, context_json,
                   trace_key, class, waiting_route) VALUES
                 ('a', 'new.example', 'after_answer', '2026-12-31T10:00:00.000000Z', 0, '2026-12-31T10:00:00.000000Z',
                  '{"version":1,"need":{"kind":"after_answer","due_at":"2026-12-31T10:00:00.000000Z"},"rechecks":[],"answered_at":null,"profiles":["default"],"asked":[],"retry_at":null,"last_error":null}',
                  '0123456789abcdef0123456789abcdef', 1, 0),
                 ('b', 'new.example', 'after_answer', '2026-12-31T10:00:00.000000Z', 0, '2026-12-31T10:00:30.000000Z',
                  '{"version":2,"need":{"kind":"after_answer","due_at":"2026-12-31T10:00:00.000000Z"},"rechecks":[],"answered_at":null,"profiles":["default"],"asked":[],"retry_at":null,"last_error":null}',
                  NULL, 1, 1),
                 ('a', 'failed.example', 'retry', '2026-12-31T09:00:00.000000Z', 3, '2026-12-31T11:00:00.000000Z',
                  '{"version":3,"need":{"kind":"retry","due_at":"2026-12-31T09:00:00.000000Z"},"rechecks":[],"answered_at":null,"profiles":["default"],"asked":[],"retry_at":"2026-12-31T11:00:00.000000Z","last_error":"HTTP 503"}',
                  NULL, 0, 0),
                 ('b', 'again.example', 'recheck', '2026-12-30T10:00:00.000000Z', 0, '2027-01-02T10:00:00.000000Z',
                  '{"version":4,"need":null,"rechecks":["2027-01-02T10:00:00.000000Z"],"answered_at":"2026-12-30T10:00:00.000000Z","profiles":["default"],"asked":[],"retry_at":null,"last_error":null}',
                  NULL, 2, 0)"#,
        )
        .unwrap();
        let all =
            "SELECT provider_id, name, reason, first_seen, attempts, next_at, context_json, trace_key, class
                   FROM lookup_queue ORDER BY provider_id, name";
        let before = rows(&c, all);
        assert_eq!(before.len(), 4);
        apply(&mut c, core).unwrap();
        assert_eq!(rows(&c, all), before);
    }

    /// The steps of the real schemas lead from one version to the next, and each makes the next schema out
    /// of an empty database. `fixtures/releases` has databases with data.
    #[test]
    fn the_real_steps_are_complete() {
        for target in [super::super::schema::CORE, super::super::schema::METRICS] {
            let versions: Vec<u32> = target.steps.iter().map(|s| s.version).collect();
            assert!(versions.is_sorted_by(|a, b| a < b), "{versions:?}");
            assert!(versions.iter().all(|v| *v < target.version), "{versions:?}");
            for v in versions {
                let mut c = Connection::open_in_memory().unwrap();
                super::super::schema::create(&mut c, &target.earlier(v).unwrap()).unwrap();
                apply(&mut c, &target).unwrap();
                assert!(matches(&c, &target).unwrap());
            }
        }
    }
}
