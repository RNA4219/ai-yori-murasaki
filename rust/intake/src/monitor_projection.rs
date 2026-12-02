use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde_json::{json, Map, Value};

create_exception!(_intake_index, StaleProjection, PyException);

/// Five public case fields shared by both views.
const BLUE_CASE_FIELDS: [&str; 5] = [
    "campaign_id",
    "intent_id",
    "status",
    "created_at",
    "last_run_at",
];

const EXCERPT_KEYS: [&str; 4] = ["finding_id", "severity", "title", "source"];

pub(super) fn invalid() -> PyErr {
    PyValueError::new_err("案件索引のJSONが不正です")
}

fn mask(s: &str, secrets: &[String]) -> String {
    secrets.iter().fold(s.to_owned(), |acc, secret| {
        acc.replace(secret.as_str(), "[REDACTED]")
    })
}

fn redact_field(value: &mut Value, secrets: &[String]) -> PyResult<()> {
    match value {
        Value::String(s) => {
            *s = mask(s, secrets);
            Ok(())
        }
        Value::Array(a) => {
            for item in a.iter_mut() {
                redact_field(item, secrets)?;
            }
            Ok(())
        }
        Value::Null => Ok(()),
        _ => Err(PyValueError::new_err(
            "redact_field expects a string, array of strings, or null",
        )),
    }
}

fn valid_counts(v: &Value) -> bool {
    let obj = match v.as_object() {
        Some(o) if o.len() == 4 => o,
        _ => return false,
    };
    let verified = match obj.get("verified_run_count").and_then(Value::as_u64) {
        Some(n) => n,
        None => return false,
    };
    let pending = match obj.get("unverified_run_count").and_then(Value::as_u64) {
        Some(n) => n,
        None => return false,
    };
    let Some(count) = obj.get("finding_count") else {
        return false;
    };
    let status = match obj.get("finding_count_status").and_then(Value::as_str) {
        Some(s) => s,
        None => return false,
    };
    match status {
        "unavailable" => verified == 0 && count.is_null(),
        "complete" => count.as_u64().is_some() && verified > 0 && pending == 0,
        "partial" => {
            pending > 0
                && count
                    .as_u64()
                    .is_some_and(|count| verified > 0 || count > 0)
        }
        _ => false,
    }
}

pub(super) fn project(
    mut row: Map<String, Value>,
    excerpt: Option<&str>,
    operator: bool,
    secrets: &[String],
) -> PyResult<Value> {
    let stored = row.remove("blue_counts");
    if operator {
        let text = excerpt.ok_or_else(invalid)?;
        let items: Vec<Map<String, Value>> = serde_json::from_str(text).map_err(|_| invalid())?;
        let projected = items
            .into_iter()
            .map(|item| {
                let fields = EXCERPT_KEYS.into_iter().map(|key| {
                    let text = item
                        .get(key)
                        .and_then(Value::as_str)
                        .map(|s| mask(s, secrets).chars().take(256).collect::<String>());
                    (key.to_owned(), Value::from(text))
                });
                Value::Object(fields.collect())
            })
            .collect();
        row.insert("finding_excerpt".to_owned(), Value::Array(projected));
    } else {
        let counts = stored
            .filter(valid_counts)
            .ok_or_else(|| StaleProjection::new_err("Blue の案件集計を更新してください"))?;
        let mut public = Map::new();
        for key in BLUE_CASE_FIELDS {
            public.insert(key.to_owned(), row.remove(key).ok_or_else(invalid)?);
        }
        if let Value::Object(counts) = counts {
            public.extend(counts);
        }
        row = public;
    }
    if !secrets.is_empty() {
        for key in BLUE_CASE_FIELDS.into_iter().chain(["unverified_run_ids"]) {
            if let Some(value) = row.get_mut(key) {
                redact_field(value, secrets)?;
            }
        }
    }
    Ok(Value::Object(row))
}

type Common = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);
type Counts = (Option<u64>, String, u64, u64);
type OperatorFields = (
    Vec<Option<String>>,
    Option<std::collections::BTreeMap<String, u64>>,
);
type LiveFields = (Common, Counts, Option<OperatorFields>);
type SeriesPosition = (String, String, bool);
pub(super) type IndexedFields = (
    LiveFields,
    Counts,
    Vec<[Option<String>; 4]>,
    Option<SeriesPosition>,
);
type IndexRecord = (String, String, String, Option<SeriesPosition>);

fn counts_json(counts: Counts) -> Value {
    let (finding_count, finding_count_status, verified_run_count, unverified_run_count) = counts;
    json!({
        "finding_count": finding_count,
        "finding_count_status": finding_count_status,
        "verified_run_count": verified_run_count,
        "unverified_run_count": unverified_run_count,
    })
}

fn live_row(fields: LiveFields) -> Value {
    let ((campaign_id, intent_id, status, created_at, last_run_at), counts, extra) = fields;
    let mut row = counts_json(counts);
    row["campaign_id"] = campaign_id.into();
    row["intent_id"] = intent_id.into();
    row["status"] = status.into();
    row["created_at"] = created_at.into();
    row["last_run_at"] = last_run_at.into();
    if let Some((ids, levels)) = extra {
        row["unverified_run_ids"] = json!(ids);
        row["severity_counts"] = json!(levels);
    }

    row
}

pub(super) fn index_record(fields: IndexedFields) -> IndexRecord {
    let ((common, counts, mut operator), blue_counts, items, position) = fields;
    let created = common.3.clone().unwrap_or_default();
    if let Some((ids, _)) = &mut operator {
        ids.truncate(4);
    }
    let mut row = live_row((common, counts, operator));
    row["blue_counts"] = counts_json(blue_counts);
    let excerpt: Vec<Value> = items
        .into_iter()
        .map(|item| {
            EXCERPT_KEYS
                .into_iter()
                .zip(item)
                .map(|(key, value)| (key, Value::from(value)))
                .collect()
        })
        .collect();
    (
        created,
        row.to_string(),
        Value::Array(excerpt).to_string(),
        position,
    )
}

#[pyfunction]
#[pyo3(signature = (rows, pagination = None))]
pub(super) fn live_page_json(
    py: Python<'_>,
    mut rows: Vec<LiveFields>,
    pagination: Option<(usize, usize)>,
) -> PyResult<Py<PyBytes>> {
    let data: Vec<u8> = py.detach(move || -> PyResult<Vec<u8>> {
        rows.sort_by_key(|(common, _, _)| common.3.as_deref().unwrap_or("").is_empty());
        let total = rows.len();
        let value = match pagination {
            Some((requested, limit)) => {
                if limit == 0 {
                    return Err(invalid());
                }
                let pages = total.div_ceil(limit).max(1);
                let page = requested.clamp(1, pages);
                let campaigns: Vec<Value> = rows
                    .into_iter()
                    .skip((page - 1) * limit)
                    .take(limit)
                    .map(live_row)
                    .collect();
                json!({"campaigns": campaigns, "total": total, "page": page, "pages": pages, "checked_at": null})
            }
            None => json!({"campaigns": rows.into_iter().map(live_row).collect::<Vec<Value>>()}),
        };
        serde_json::to_vec(&value).map_err(|_| invalid())
    })?;
    Ok(PyBytes::new(py, &data).unbind())
}
