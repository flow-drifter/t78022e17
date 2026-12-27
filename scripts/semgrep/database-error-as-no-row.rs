// What database-error-as-no-row.yaml must and must not find: `semgrep scan --test scripts/semgrep`.

fn errors_read_as_no_row(c: &Connection) -> Result<()> {
    // ruleid: database-error-as-no-row
    let a: Option<i64> = c.query_row("SELECT 1", [], |r| r.get(0)).ok();
    // ruleid: database-error-as-no-row
    let b: i64 = c.query_row("SELECT 1", [], |r| r.get(0)).unwrap_or_default();
    // ruleid: database-error-as-no-row
    let d: i64 = c.query_row("SELECT 1", [], |r| r.get(0)).unwrap_or(0);
    // ruleid: database-error-as-no-row
    if let Ok(n) = c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0)) {
        use_it(n);
    }
    Ok(())
}

fn only_a_missing_row_is_none(c: &Connection) -> Result<Option<i64>> {
    // ok: database-error-as-no-row
    let n: i64 = c.query_row("SELECT count(*) FROM t", [], |r| r.get(0))?;
    // ok: database-error-as-no-row
    Ok(c.query_row("SELECT 1", [], |r| r.get(0)).optional()?)
}
