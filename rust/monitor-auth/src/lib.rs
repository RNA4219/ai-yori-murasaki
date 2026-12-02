use pyo3::exceptions::{PyException, PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyModule;
use std::path::PathBuf;

mod challenge;
mod db;
mod proof;
mod registration;
mod view;

pyo3::create_exception!(_monitor_auth, Rejected, PyException);

fn map_db_error(err: db::Error) -> PyErr {
    match err {
        db::Error::Rejected(msg, wait) => Rejected::new_err((msg, wait)),
        db::Error::Storage(msg) => PyOSError::new_err(msg),
    }
}

#[pyclass(frozen)]
struct FactorDb {
    path: PathBuf,
    cipher: fernet::Fernet,
}

#[pymethods]
impl FactorDb {
    #[new]
    fn new(py: Python<'_>, path: PathBuf, key: &str) -> PyResult<Self> {
        let cipher =
            fernet::Fernet::new(key).ok_or_else(|| PyValueError::new_err("invalid fernet key"))?;
        py.detach(|| db::init(&path)).map_err(map_db_error)?;
        Ok(FactorDb { path, cipher })
    }

    fn enrolled(&self, py: Python<'_>, subject: String) -> PyResult<bool> {
        let path = &self.path;
        py.detach(|| db::enrolled(path, &subject))
            .map_err(map_db_error)
    }

    fn confirm(
        &self,
        py: Python<'_>,
        subject: String,
        seed: String,
        code: String,
        now: f64,
    ) -> PyResult<Vec<String>> {
        let path = &self.path;
        let cipher = &self.cipher;
        py.detach(move || db::confirm(path, cipher, &subject, &seed, &code, now))
            .map_err(map_db_error)
    }

    fn verify(
        &self,
        py: Python<'_>,
        subject: String,
        code: String,
        recovery: bool,
        now: f64,
    ) -> PyResult<()> {
        let path = &self.path;
        let cipher = &self.cipher;
        py.detach(move || db::verify(path, cipher, &subject, &code, recovery, now))
            .map_err(map_db_error)
    }
}

#[pyfunction]
fn new_seed() -> PyResult<String> {
    proof::new_seed().map_err(PyValueError::new_err)
}

#[pymodule]
fn _monitor_auth(py: Python<'_>, module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("Rejected", py.get_type::<Rejected>())?;
    module.add_class::<FactorDb>()?;
    module.add_function(wrap_pyfunction!(new_seed, module)?)?;
    registration::install(module)?;
    challenge::install(module)?;
    view::install(module)?;
    Ok(())
}
