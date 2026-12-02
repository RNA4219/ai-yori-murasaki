// src/challenge.rs
use pyo3::prelude::*;

/// Python-visible challenge record mirroring the legacy dataclass.
#[pyclass(get_all, set_all)]
pub struct Challenge {
    subject: String,
    expiry: f64,
    identity_expiry: f64,
    target: String,
    seed: Option<String>,
    shown: bool,
    failures: i64,
}

#[pymethods]
impl Challenge {
    /// Legacy positional/keyword order: subject, expiry, identity_expiry,
    /// target, seed=None, shown=false, failures=0.
    #[new]
    #[pyo3(signature = (
        subject,
        expiry,
        identity_expiry,
        target,
        seed = None,
        shown = false,
        failures = 0
    ))]
    fn new(
        subject: String,
        expiry: f64,
        identity_expiry: f64,
        target: String,
        seed: Option<String>,
        shown: bool,
        failures: i64,
    ) -> Self {
        Self {
            subject,
            expiry,
            identity_expiry,
            target,
            seed,
            shown,
            failures,
        }
    }

    /// Stage selector: enroll when a seed is stored, otherwise recovery when
    /// requested, otherwise verify.
    fn stage(&self, recovery_requested: bool) -> &'static str {
        if self.seed.is_some() {
            "enroll"
        } else if recovery_requested {
            "recovery"
        } else {
            "verify"
        }
    }

    /// First GET reveals the stored seed once; later reads come back empty.
    fn reveal_seed(&mut self) -> String {
        if self.shown {
            return String::new();
        }
        self.shown = true;
        self.seed.clone().unwrap_or_default()
    }

    /// Mode check plus enrollment lockout gate.
    /// Returns (status, retry_after).
    #[pyo3(signature = (stage, mode, now))]
    fn post_guard(&self, stage: &str, mode: Option<&str>, now: f64) -> (u16, i64) {
        let expected = match stage {
            "enroll" => "enroll",
            "verify" => "app",
            "recovery" => "recovery",
            _ => "",
        };
        if mode != Some(expected) {
            return (400, 0);
        }
        if stage == "enroll" && self.failures >= 5 {
            let remaining = (self.expiry - now).max(0.0) as i64;
            return (429, remaining.max(1));
        }
        (200, 0)
    }

    /// Rejection handling: failures only count at enroll.
    /// Returns (status, retry_after).
    fn rejected(&mut self, stage: &str, delay: i64, now: f64) -> (u16, i64) {
        if stage == "enroll" {
            self.failures += 1;
        }
        if delay > 0 {
            return (429, delay);
        }
        if stage == "enroll" && self.failures >= 5 {
            let remaining = (self.expiry - now).max(0.0) as i64;
            return (429, remaining.max(1));
        }
        (400, 0)
    }
}

pub(crate) fn install(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Challenge>()?;
    m.add_class::<ChallengePool>()?;
    Ok(())
}

#[pyclass]
#[derive(Default)]
pub struct ChallengePool {
    items: Vec<(String, Py<Challenge>)>,
}

const CHALLENGE_POOL_MAX: usize = 256;

#[pymethods]
impl ChallengePool {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn insert(&mut self, py: Python<'_>, token: String, challenge: Py<Challenge>, now: f64) {
        // Drop expired entries and any prior entry with the same token.
        self.items.retain(|(tok, ch)| {
            tok != &token && ch.bind(py).try_borrow().is_ok_and(|c| c.expiry > now)
        });

        // Enforce the bound: evict the entry with the minimum expiry,
        // earliest-inserted on ties.
        if self.items.len() >= CHALLENGE_POOL_MAX {
            let mut evict = 0usize;
            let mut evict_expiry = f64::INFINITY;
            for (i, (_, ch)) in self.items.iter().enumerate() {
                let expiry = ch
                    .bind(py)
                    .try_borrow()
                    .map(|c| c.expiry)
                    .unwrap_or(f64::NEG_INFINITY);
                if expiry < evict_expiry {
                    evict = i;
                    evict_expiry = expiry;
                }
            }
            self.items.remove(evict);
        }

        self.items.push((token, challenge));
    }

    fn active(&mut self, py: Python<'_>, token: &str, now: f64) -> Option<Py<Challenge>> {
        let idx = self.items.iter().position(|(tok, _)| tok == token)?;
        let active = self.items[idx]
            .1
            .bind(py)
            .try_borrow()
            .is_ok_and(|c| c.expiry > now);
        if active {
            Some(self.items[idx].1.clone_ref(py))
        } else {
            self.items.remove(idx);
            None
        }
    }

    fn remove(&mut self, token: &str) {
        if let Some(idx) = self.items.iter().position(|(tok, _)| tok == token) {
            self.items.remove(idx);
        }
    }

    fn __contains__(&self, token: &str) -> bool {
        self.items.iter().any(|(tok, _)| tok == token)
    }
}
