use super::proof::{digest, match_step, recovery_codes};
use fernet::Fernet;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::time::Duration;

#[derive(Debug)]
pub(crate) enum Error {
    Rejected(&'static str, i64),
    Storage(String),
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Storage(e.to_string())
    }
}

pub(crate) fn connect(path: &Path) -> Result<Connection, Error> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(10))?;
    Ok(conn)
}

pub fn init(path: &Path) -> Result<(), Error> {
    let conn = connect(path)?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS factors (
            subject TEXT PRIMARY KEY,
            seed_enc BLOB NOT NULL,
            last_step INTEGER NOT NULL,
            failed_count INTEGER NOT NULL,
            locked_until REAL NOT NULL,
            recovery_json TEXT NOT NULL
        )",
        [],
    )?;
    Ok(())
}

pub fn enrolled(path: &Path, subject: &str) -> Result<bool, Error> {
    let conn = connect(path)?;
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM factors WHERE subject = ?1)",
            params![subject],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(false);
    Ok(exists)
}

pub fn confirm(
    path: &Path,
    cipher: &Fernet,
    subject: &str,
    seed: &str,
    code: &str,
    now: f64,
) -> Result<Vec<String>, Error> {
    let mut conn = connect(path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let exists: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM factors WHERE subject = ?1)",
            params![subject],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(false);

    if exists {
        return Err(Error::Rejected("subject already enrolled", 0));
    }

    let step =
        match_step(seed, code, now).ok_or(Error::Rejected("invalid confirmation code", 0))?;

    let codes = recovery_codes().map_err(|e| Error::Storage(e.to_owned()))?;

    let digests: Vec<String> = codes.iter().map(|c| digest(c)).collect();
    let recovery_json =
        serde_json::to_string(&digests).map_err(|e| Error::Storage(e.to_string()))?;

    let seed_enc = cipher.encrypt(seed.as_bytes()).into_bytes();

    tx.execute(
        "INSERT INTO factors (subject, seed_enc, last_step, failed_count, locked_until, recovery_json) VALUES (?1, ?2, ?3, 0, 0.0, ?4)",
        params![subject, seed_enc, step, recovery_json],
    )?;

    tx.commit()?;

    Ok(codes)
}

pub fn verify(
    path: &Path,
    cipher: &Fernet,
    subject: &str,
    code: &str,
    recovery: bool,
    now: f64,
) -> Result<(), Error> {
    let mut conn = connect(path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let row: Option<(Vec<u8>, i64, i64, f64, String)> = tx
        .query_row(
            "SELECT seed_enc, last_step, failed_count, locked_until, recovery_json FROM factors WHERE subject = ?1",
            params![subject],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;

    let (seed_enc, last_step, failed_count, locked_until, recovery_json) = match row {
        Some(t) => t,
        None => {
            return Err(Error::Rejected("subject not enrolled", 0));
        }
    };

    if locked_until > now {
        return Err(Error::Rejected(
            "factor locked",
            (locked_until - now) as i64 + 1,
        ));
    }

    let mut matched = false;

    if recovery {
        let mut codes: Vec<String> = serde_json::from_str(&recovery_json)
            .map_err(|_| Error::Storage("invalid recovery record".into()))?;
        let input_digest = digest(code);
        if let Some(pos) = codes.iter().position(|c| c == &input_digest) {
            codes.remove(pos);
            tx.execute(
                "UPDATE factors SET recovery_json = ?1, failed_count = 0, locked_until = 0 WHERE subject = ?2",
                params![serde_json::to_string(&codes).map_err(|e| Error::Storage(e.to_string()))?, subject],
            )?;
            matched = true;
        }
    } else {
        let encrypted = std::str::from_utf8(&seed_enc)
            .map_err(|_| Error::Storage("invalid encrypted seed".into()))?;
        let seed = cipher
            .decrypt(encrypted)
            .map_err(|_| Error::Storage("cannot decrypt factor".into()))?;
        let seed = std::str::from_utf8(&seed)
            .map_err(|_| Error::Storage("invalid seed encoding".into()))?;
        if let Some(step) = match_step(seed, code, now) {
            if step > last_step {
                tx.execute(
                    "UPDATE factors SET last_step = ?1, failed_count = 0, locked_until = 0 WHERE subject = ?2",
                    params![step, subject],
                )?;
                matched = true;
            }
        }
    }

    if matched {
        tx.commit()?;
        return Ok(());
    }

    let (new_failed, retry_after) = if failed_count >= 4 {
        (0, 900i64)
    } else {
        (failed_count + 1, 0)
    };

    let new_locked = if failed_count >= 4 { now + 900.0 } else { 0.0 };

    tx.execute(
        "UPDATE factors SET failed_count = ?1, locked_until = ?2 WHERE subject = ?3",
        params![new_failed, new_locked, subject],
    )?;
    tx.commit()?;

    Err(Error::Rejected("invalid code", retry_after))
}
