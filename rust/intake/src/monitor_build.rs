use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use super::monitor_projection::{index_record, IndexedFields};
use pyo3::prelude::*;
use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};

pyo3::import_exception!(sqlite3, IntegrityError);
pyo3::import_exception!(sqlite3, OperationalError);
pyo3::import_exception!(sqlite3, DatabaseError);
pyo3::import_exception!(ai_yori_murasaki.jsonio, DataError);

enum BuildError {
    Sql(rusqlite::Error),
    Python(PyErr),
}

type Result<T> = std::result::Result<T, BuildError>;

impl From<rusqlite::Error> for BuildError {
    fn from(err: rusqlite::Error) -> Self {
        BuildError::Sql(err)
    }
}

impl From<PyErr> for BuildError {
    fn from(err: PyErr) -> Self {
        BuildError::Python(err)
    }
}

impl BuildError {
    fn into_pyerr(self) -> PyErr {
        match self {
            BuildError::Python(err) => err,
            BuildError::Sql(err) => match err.sqlite_error_code() {
                Some(ErrorCode::ConstraintViolation) => IntegrityError::new_err(err.to_string()),
                Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => {
                    DatabaseError::new_err(err.to_string())
                }
                _ => OperationalError::new_err(err.to_string()),
            },
        }
    }
}

fn with_source<T>(
    source: &Py<PyAny>,
    f: impl FnOnce(&Bound<'_, PyAny>) -> PyResult<T>,
) -> PyResult<T> {
    Python::attach(|py| f(source.bind(py)))
}

struct CachedRun {
    cid: String,
    inputs: String,
    objects: String,
    refresh: bool,
}

fn setup(db: &Connection, version: i64, current: i64) -> Result<()> {
    if version == 0 {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (checked_at TEXT, total INTEGER);
             CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, created TEXT, row_json TEXT, excerpt TEXT);
             CREATE INDEX IF NOT EXISTS cases_by_date ON cases(created DESC, id);
             CREATE TABLE catalog (rid TEXT PRIMARY KEY, hint TEXT);
             CREATE TABLE catalog_meta (stamp TEXT NOT NULL);
             CREATE TABLE run_cache (rid TEXT PRIMARY KEY, cid TEXT, inputs TEXT, objects TEXT, part TEXT);
             CREATE INDEX runs_by_case ON run_cache(cid, rid);",
        )?;
    } else if !(0..=current).contains(&version) {
        return Err(DataError::new_err("未知のモニター索引形式です").into());
    }
    if version < 2 {
        db.execute_batch(
            "CREATE TABLE case_series (cid TEXT PRIMARY KEY, family TEXT, moment TEXT, dated INTEGER);
             CREATE INDEX series_by_time ON case_series(family, moment, cid);",
        )?;
    }
    if version < current {
        db.pragma_update(None, "user_version", current)?;
    }
    Ok(())
}

fn catalog(
    db: &Connection,
    source: &Py<PyAny>,
    full: bool,
) -> Result<BTreeMap<String, Option<String>>> {
    let stamp: String = with_source(source, |s| s.call_method0("catalog_stamp")?.extract())?;

    if !full {
        let meta: Option<String> = db
            .query_row("SELECT stamp FROM catalog_meta", [], |row| row.get(0))
            .optional()?;
        if meta.as_deref() == Some(stamp.as_str()) {
            let mut out = BTreeMap::new();
            let mut stmt = db.prepare("SELECT rid, hint FROM catalog")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })?;
            for row in rows {
                let (rid, hint) = row?;
                out.insert(rid, hint);
            }
            return Ok(out);
        }
    }

    let hints: BTreeMap<String, Option<String>> =
        with_source(source, |s| s.call_method0("catalog_hints")?.extract())?;

    db.execute("DELETE FROM catalog", [])?;
    {
        let mut ins = db.prepare("INSERT INTO catalog (rid, hint) VALUES (?1, ?2)")?;
        for (rid, hint) in &hints {
            ins.execute(params![rid, hint])?;
        }
    }
    db.execute("DELETE FROM catalog_meta", [])?;
    db.execute(
        "INSERT INTO catalog_meta (stamp) VALUES (?1)",
        params![stamp],
    )?;
    Ok(hints)
}

fn previous_runs(
    db: &Connection,
    source: &Py<PyAny>,
    full: bool,
    old_projection: bool,
) -> Result<HashMap<String, CachedRun>> {
    let mut runs: HashMap<String, CachedRun> = HashMap::new();
    if full {
        db.execute("DELETE FROM run_cache", [])?;
        return Ok(runs);
    }

    let mut stmt = db.prepare(
        "SELECT rid, cid, inputs, objects, CASE WHEN ?1 THEN part ELSE NULL END FROM run_cache",
    )?;
    let mut rows = stmt.query(params![old_projection])?;

    while let Some(row) = rows.next()? {
        let rid: String = row.get(0)?;
        let cid: String = row.get(1)?;
        let inputs: String = row.get(2)?;
        let objects: String = row.get(3)?;
        let part: Option<String> = row.get(4)?;

        let refresh = match part {
            Some(part) => with_source(source, |s| {
                s.call_method1("needs_projection_refresh", (part,))?
                    .extract::<bool>()
            })?,
            None => false,
        };

        runs.insert(
            rid,
            CachedRun {
                cid,
                inputs,
                objects,
                refresh,
            },
        );
    }

    Ok(runs)
}

fn update_runs(
    db: &Connection,
    source: &Py<PyAny>,
    hints: &BTreeMap<String, Option<String>>,
    full: bool,
    old_projection: bool,
) -> Result<(BTreeSet<String>, usize, usize)> {
    let mut previous = previous_runs(db, source, full, old_projection)?;
    let disk: Vec<String> = with_source(source, |s| s.call_method0("disk_runs")?.extract())?;
    let ids: BTreeSet<_> = disk.into_iter().chain(hints.keys().cloned()).collect();
    let mut affected: BTreeSet<String> = BTreeSet::new();
    let mut verified = 0usize;
    let mut stmt = db.prepare("INSERT OR REPLACE INTO run_cache VALUES (?1, ?2, ?3, ?4, ?5)")?;
    for rid in ids {
        let hint = hints.get(&rid).and_then(Option::as_deref);
        let inputs: String = with_source(source, |s| {
            s.call_method1("run_inputs", (&rid, hint))?.extract()
        })?;
        let old = previous.remove(&rid);
        if let Some(old) = old.as_ref() {
            if !old.refresh
                && old.inputs == inputs
                && (old.objects == "{}"
                    || old.objects
                        == with_source(source, |s| {
                            s.call_method1("cached_objects", (&old.objects,))?
                                .extract::<String>()
                        })?)
            {
                continue;
            }
        }
        let (cid, objects, part): (String, String, String) = with_source(source, |s| {
            s.call_method1("verify_run", (&rid, hint))?.extract()
        })?;
        stmt.execute(params![rid, cid, inputs, objects, part])?;
        verified += 1;
        if !full {
            affected.insert(cid);
            if let Some(old) = old {
                affected.insert(old.cid);
            }
        }
    }
    let removed = previous.len();
    let mut delete = db.prepare("DELETE FROM run_cache WHERE rid = ?1")?;
    for (rid, old) in previous {
        delete.execute([rid])?;
        affected.insert(old.cid);
    }
    Ok((affected, verified, removed))
}

fn store_case(db: &Connection, source: &Py<PyAny>, cid: &str, summary: &Py<PyAny>) -> Result<()> {
    let fields: IndexedFields = with_source(source, |s| {
        s.call_method1("case_fields", (cid, summary))?.extract()
    })?;
    let (created, row, excerpt, series) = index_record(fields);

    let mut stmt = db.prepare_cached("INSERT OR REPLACE INTO cases VALUES (?1, ?2, ?3, ?4)")?;
    stmt.execute(params![cid, created, row, excerpt])?;

    if let Some((family, moment, dated)) = series {
        let mut stmt = db.prepare_cached("INSERT INTO case_series VALUES (?1, ?2, ?3, ?4)")?;
        stmt.execute(params![cid, family, moment, dated])?;
    }

    Ok(())
}

fn project_rows(db: &Connection, source: &Py<PyAny>, mut rows: rusqlite::Rows<'_>) -> Result<()> {
    let mut current: Option<(String, Py<PyAny>)> = None;

    while let Some(row) = rows.next()? {
        let cid: String = row.get(0)?;
        let part: String = row.get(1)?;

        if current.as_ref().map(|(id, _)| id.as_str()) != Some(cid.as_str()) {
            if let Some((old_cid, summary)) = current.take() {
                store_case(db, source, &old_cid, &summary)?;
            }
            let summary = with_source(source, |s| Ok(s.call_method0("new_summary")?.unbind()))?;
            current = Some((cid, summary));
        }
        if let Some((_, summary)) = &current {
            with_source(source, |s| {
                s.call_method1("include_part", (summary, part)).map(|_| ())
            })?;
        }
    }

    if let Some((last_cid, summary)) = &current {
        store_case(db, source, last_cid, summary)?;
    }

    Ok(())
}

fn rebuild_cases(
    db: &Connection,
    source: &Py<PyAny>,
    all: bool,
    affected: &BTreeSet<String>,
) -> Result<()> {
    if all {
        db.execute("DELETE FROM case_series", [])?;
        db.execute("DELETE FROM cases", [])?;
        let mut stmt = db.prepare("SELECT cid, part FROM run_cache ORDER BY cid, rid")?;
        let rows = stmt.query([])?;
        project_rows(db, source, rows)?;
    } else {
        let mut clear_series = db.prepare("DELETE FROM case_series WHERE cid = ?1")?;
        let mut clear_case = db.prepare("DELETE FROM cases WHERE id = ?1")?;
        let mut stmt = db.prepare("SELECT cid, part FROM run_cache WHERE cid = ?1 ORDER BY rid")?;
        for cid in affected {
            clear_series.execute([cid])?;
            clear_case.execute([cid])?;
            let rows = stmt.query([cid])?;
            project_rows(db, source, rows)?;
        }
    }
    Ok(())
}

#[pyfunction]
pub(super) fn build_monitor_index(
    py: Python<'_>,
    path: PathBuf,
    full: bool,
    current: i64,
    source: Py<PyAny>,
) -> PyResult<(i64, String, bool, usize, usize)> {
    py.detach(move || -> Result<_> {
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        setup(&tx, version, current)?;
        let full = full || version == 0;
        let hints = catalog(&tx, &source, full)?;
        let (affected, checked, removed) =
            update_runs(&tx, &source, &hints, full, version < current)?;
        rebuild_cases(&tx, &source, full || version < current, &affected)?;
        let total: i64 = tx.query_row("SELECT COUNT(*) FROM cases", [], |r| r.get(0))?;
        let stamp: String = with_source(&source, |s| s.call_method0("checked_at")?.extract())?;
        tx.execute("DELETE FROM meta", [])?;
        tx.execute(
            "INSERT INTO meta (checked_at, total) VALUES (?1, ?2)",
            params![stamp, total],
        )?;
        tx.commit()?;
        Ok((total, stamp, full, checked, removed))
    })
    .map_err(BuildError::into_pyerr)
}
