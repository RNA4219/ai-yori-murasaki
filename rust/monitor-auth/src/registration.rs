// FILE: ai_yori_murasaki/registration.rs
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

/// Validate and lowercase a single DNS label (1–63 chars, ASCII alnum + hyphen,
/// no leading/trailing hyphen). Returns the lowercased label or None.
fn normalize_label(label: &str) -> Option<String> {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return None;
    }
    let mut out = String::with_capacity(bytes.len());
    for (i, &b) in bytes.iter().enumerate() {
        let ok = b.is_ascii_alphanumeric() || (b == b'-' && i != 0 && i + 1 != bytes.len());
        if !ok {
            return None;
        }
        out.push((b as char).to_ascii_lowercase());
    }
    Some(out)
}

/// Validate a domain: ASCII, >= 2 labels, each label <= 63 chars, overall <= 253,
/// last label not all digits. Returns the lowercased domain or None.
#[pyfunction]
fn normalize_domain(value: &str) -> Option<String> {
    if value.is_empty() || !value.is_ascii() || value.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let last = labels[labels.len() - 1];
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut out = String::with_capacity(value.len());
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        out.push_str(&normalize_label(label)?);
    }
    Some(out)
}

/// Normalize an email: strip Python-style whitespace (including C0 controls
/// 0x1C–0x1F) from both ends, require exactly one '@', ASCII printable local
/// part without spaces, valid domain. Local part case is preserved.
#[pyfunction]
fn normalize_email(value: &str) -> PyResult<String> {
    let raw = value.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c));
    if raw.is_empty() || raw.len() > 254 || !raw.is_ascii() || raw.matches('@').count() != 1 {
        return Err(PyValueError::new_err("invalid email"));
    }
    let (local, host) = raw.split_once('@').expect("exactly one '@'");
    let domain = normalize_domain(host).ok_or_else(|| PyValueError::new_err("invalid email"))?;
    if local.is_empty()
        || !local.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || local.bytes().any(|b| b == b' ')
    {
        return Err(PyValueError::new_err("invalid email"));
    }
    Ok(format!("{local}@{domain}"))
}

/// Compare a registration claim against an email that has already been
/// verified: both sides are normalized, and `verified` must be true.
#[pyfunction]
fn registration_matches(expected: &str, email: &str, verified: bool) -> bool {
    if !verified {
        return false;
    }
    normalize_email(email).is_ok_and(|normalized| normalized == expected)
}

#[pyfunction]
fn registration_action(path: &str, method: &str, host_ok: bool, origin_ok: bool) -> &'static str {
    if !host_ok {
        return if method == "POST" {
            "bad_host"
        } else {
            "canonical"
        };
    }
    if method == "POST" && !origin_ok {
        return "bad_origin";
    }
    match path {
        "/auth/login" => {
            if method == "GET" {
                "login"
            } else {
                "method"
            }
        }
        "/auth/mfa" => "factor",
        "/auth/register" => {
            if method == "GET" {
                "register_form"
            } else if method == "POST" {
                "register_submit"
            } else {
                "method"
            }
        }
        _ => "unknown",
    }
}

#[pyfunction]
fn registration_email(value: &str, csrf_valid: bool) -> (u16, String) {
    if !csrf_valid {
        return (403, String::new());
    }
    match normalize_email(value) {
        Ok(email) => (200, email),
        Err(_) => (400, String::new()),
    }
}

pub(crate) fn install(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(registration_action, m)?)?;
    m.add_function(wrap_pyfunction!(registration_email, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_domain, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_email, m)?)?;
    m.add_function(wrap_pyfunction!(registration_matches, m)?)?;
    Ok(())
}
