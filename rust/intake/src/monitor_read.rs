use pyo3::exceptions::{PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::path::PathBuf;
use std::sync::Mutex;

type Page = (Option<String>, i64, i64, i64, Vec<(String, Option<String>)>);
type Runs = Vec<(String, String)>;
type Selection = (Runs, Vec<String>, Option<(String, Runs)>);

/// Read-only monitor over the case-list database.
#[pyclass(frozen)]
pub(super) struct MonitorReader {
    db: Mutex<Option<Connection>>,
    #[pyo3(get)]
    version: i64,
}

impl MonitorReader {
    /// Run `work` against the shared connection, releasing the GIL for
    /// the duration of the database access.
    fn read<T: Send>(
        &self,
        py: Python<'_>,
        work: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send,
    ) -> PyResult<T> {
        py.detach(move || {
            let guard = self
                .db
                .lock()
                .map_err(|_| PyErr::new::<PyRuntimeError, _>("monitor reader is closed"))?;
            let conn = guard
                .as_ref()
                .ok_or_else(|| PyErr::new::<PyRuntimeError, _>("monitor reader is closed"))?;
            work(conn).map_err(|_| PyErr::new::<PyOSError, _>("database read failed"))
        })
    }
}

#[pymethods]
impl MonitorReader {
    /// Open the database read-only and capture `PRAGMA user_version`.
    #[new]
    fn new(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        let (db, version) = py
            .detach(move || -> rusqlite::Result<(Connection, i64)> {
                let db = Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                db.execute_batch("BEGIN")?;
                let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
                Ok((db, version))
            })
            .map_err(|_| PyErr::new::<PyOSError, _>("failed to open monitor database"))?;
        Ok(Self {
            db: Mutex::new(Some(db)),
            version,
        })
    }

    fn close(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(move || {
            let mut guard = self
                .db
                .lock()
                .map_err(|_| PyRuntimeError::new_err("monitor reader lock failed"))?;
            drop(guard.take());
            Ok(())
        })
    }

    fn page(&self, py: Python<'_>, requested: i64, limit: i64, operator: bool) -> PyResult<Page> {
        if limit <= 0 {
            return Err(PyValueError::new_err("limit must be positive"));
        }
        self.read(py, move |db| {
            let (checked_at, total): (Option<String>, i64) =
                db.query_row("SELECT checked_at, total FROM meta", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            let pages = if total > 0 {
                1 + (total - 1) / limit
            } else {
                1
            };
            let page = requested.min(pages);
            let offset = page.saturating_sub(1).saturating_mul(limit).max(0);
            let count = limit.min((total - offset).max(0));
            let from_end = total - offset - count;
            // The count and sort index belong to the same transaction. Skip from
            // the nearer end, then present the selected rows in display order.
            let (order, skip) = if from_end < offset {
                ("created ASC, id DESC", from_end)
            } else {
                ("created DESC, id", offset)
            };
            let excerpt = if operator { "c.excerpt" } else { "NULL" };
            let sql = format!(
                "SELECT c.row_json,{excerpt} FROM (SELECT rowid AS k, created, id FROM cases \
                 ORDER BY {order} LIMIT ?1 OFFSET ?2) p CROSS JOIN cases c ON c.rowid=p.k \
                 ORDER BY p.created DESC,p.id"
            );
            let mut stmt = db.prepare(&sql)?;
            let rows = stmt
                .query_map(params![count, skip], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((checked_at, total, page, pages, rows))
        })
    }

    fn page_json(
        &self,
        py: Python<'_>,
        pagination: (i64, i64),
        operator: bool,
        secrets: Vec<String>,
        current_version: i64,
        legacy_counts: &Bound<'_, PyAny>,
    ) -> PyResult<Py<pyo3::types::PyBytes>> {
        use super::monitor_projection::{invalid, project, StaleProjection};
        use pyo3::types::PyBytes;
        use serde_json::{json, Map, Value};
        let (requested, limit) = pagination;
        let (checked_at, total, page, pages, rows) = self.page(py, requested, limit, operator)?;
        let stale = !rows.is_empty()
            && self.version != current_version
            && (operator || !(1..current_version).contains(&self.version));
        if stale {
            return Err(StaleProjection::new_err(
                "案件索引の公開項目を更新してください",
            ));
        }
        let mut parsed = py.detach(move || {
            rows.into_iter()
                .map(|(raw, excerpt)| {
                    let row: Map<String, Value> =
                        serde_json::from_str(&raw).map_err(|_| invalid())?;
                    Ok((row, excerpt))
                })
                .collect::<PyResult<Vec<_>>>()
        })?;
        // Older Blue indexes recover the public counts from the pinned run cache.
        if self.version != current_version {
            for (row, _) in &mut parsed {
                let cid = row
                    .get("campaign_id")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid)?;
                let raw: String = legacy_counts.call1((cid,))?.extract()?;
                row.insert(
                    "blue_counts".into(),
                    serde_json::from_str(&raw).map_err(|_| invalid())?,
                );
            }
        }
        let bytes = py.detach(move || -> PyResult<Vec<u8>> {
            let campaigns: Vec<Value> = parsed
                .into_iter()
                .map(|(row, excerpt)| project(row, excerpt.as_deref(), operator, &secrets))
                .collect::<PyResult<Vec<_>>>()?;
            serde_json::to_vec(&json!({
                "campaigns": campaigns,
                "page": page,
                "pages": pages,
                "total": total,
                "checked_at": checked_at,
            }))
            .map_err(|_| invalid())
        })?;
        Ok(PyBytes::new(py, &bytes).unbind())
    }

    fn legacy_parts(&self, py: Python<'_>, cid: String) -> PyResult<Vec<String>> {
        self.read(py, move |db| {
            let mut stmt = db.prepare("SELECT part FROM run_cache WHERE cid = ? ORDER BY rid")?;
            let rows = stmt.query_map(params![cid], |row| row.get(0))?;
            rows.collect()
        })
    }

    fn catalog_stamp(&self, py: Python<'_>) -> PyResult<Option<String>> {
        self.read(py, |db| {
            db.query_row("SELECT stamp FROM catalog_meta", [], |row| row.get(0))
                .optional()
                .map(|opt| opt.flatten())
        })
    }

    fn selection(
        &self,
        py: Python<'_>,
        cid: String,
        compare: bool,
        selected: Option<String>,
    ) -> PyResult<Selection> {
        self.read(py, move |db| {
            selection(db, &cid, compare, selected.as_deref())
        })
    }
}

fn runs(db: &Connection, cid: &str) -> rusqlite::Result<Runs> {
    let mut stmt = db.prepare("SELECT rid, inputs FROM run_cache WHERE cid = ? ORDER BY rid")?;
    let mut rows = stmt.query(params![cid])?;
    let mut out: Runs = Vec::new();
    while let Some(row) = rows.next()? {
        let rid: String = row.get(0)?;
        let inputs: String = row.get(1)?;
        out.push((rid, inputs));
    }
    Ok(out)
}

fn candidates(db: &Connection, cid: &str) -> rusqlite::Result<Vec<String>> {
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT family, moment FROM case_series WHERE cid = ? AND dated = 1",
            params![cid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((family, moment)) = row else {
        return Ok(Vec::new());
    };
    let mut stmt = db.prepare(
        "SELECT cid FROM case_series WHERE family = ? AND moment = \
         (SELECT max(moment) FROM case_series WHERE family = ? AND moment < ?) ORDER BY cid",
    )?;
    let mut rows = stmt.query(params![family, family, moment])?;
    let mut out: Vec<String> = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(r.get(0)?);
    }
    Ok(out)
}

fn selection(
    db: &Connection,
    cid: &str,
    compare: bool,
    selected: Option<&str>,
) -> rusqlite::Result<Selection> {
    let current = runs(db, cid)?;
    let mut cands: Vec<String> = Vec::new();
    if !current.is_empty() && compare {
        cands = candidates(db, cid)?;
    }
    let previous: Option<(String, Runs)> = if cands.len() == 1 {
        let id = cands[0].clone();
        Some((id.clone(), runs(db, &id)?))
    } else if let Some(sel) = selected {
        if cands.iter().any(|c| c == sel) {
            Some((sel.to_owned(), runs(db, sel)?))
        } else {
            None
        }
    } else {
        None
    };
    Ok((current, cands, previous))
}
