"""TOTP factor store: enrollment, verification, lockout, single-use recovery codes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from pathlib import Path

import pyotp
from cryptography.fernet import Fernet

_STEP = 30
_WINDOW = 1
_MAX_FAILS = 5
_LOCK_SECS = 900
_RECOVERY_COUNT = 10

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS factors ("
    "subject TEXT PRIMARY KEY, seed_enc BLOB NOT NULL, last_step INTEGER NOT NULL,"
    "failed_count INTEGER NOT NULL, locked_until REAL NOT NULL,"
    "recovery_json TEXT NOT NULL)"
)


class FactorRejected(Exception):
    """Invalid proof or locked factor; retry_after is seconds until unlock."""

    def __init__(self, message: str = "factor rejected", retry_after: int = 0):
        super().__init__(message)
        self.retry_after = int(retry_after)


def new_seed() -> str:
    """Return a fresh base32 TOTP seed."""
    return pyotp.random_base32()


def _digest(code: str) -> str:
    text = str(code).strip().upper().replace("-", "").replace(" ", "")
    return hashlib.sha256(text.encode()).hexdigest()


def _recovery_codes() -> list[str]:
    codes = []
    for _ in range(_RECOVERY_COUNT):
        text = base64.b32encode(secrets.token_bytes(16)).decode().rstrip("=")
        codes.append("-".join(text[i:i + 4] for i in range(0, len(text), 4)))
    return codes


class FactorStore:
    def __init__(self, path: Path, key: bytes, *, clock=time.time):
        self._path = Path(path)
        self._fernet = Fernet(key)
        self._clock = clock
        con = self._connect()
        try:
            con.execute(_SCHEMA)
        finally:
            con.close()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self._path, timeout=10.0, isolation_level=None)
        con.row_factory = sqlite3.Row
        return con

    def enrolled(self, subject: str) -> bool:
        con = self._connect()
        try:
            return con.execute("SELECT 1 FROM factors WHERE subject=?",
                               (subject,)).fetchone() is not None
        finally:
            con.close()

    def confirm(self, subject: str, seed: str, code: str) -> list[str]:
        now = self._clock()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            try:
                if con.execute("SELECT 1 FROM factors WHERE subject=?",
                               (subject,)).fetchone() is not None:
                    raise FactorRejected("subject already enrolled")
                step = self._match_step(seed, code, now)
                if step is None:
                    raise FactorRejected("invalid confirmation code")
                codes = _recovery_codes()
                con.execute(
                    "INSERT INTO factors VALUES (?,?,?,?,?,?)",
                    (subject, self._fernet.encrypt(seed.encode()), step, 0,
                     0.0, json.dumps([_digest(c) for c in codes])))
            except FactorRejected:
                con.commit()
                raise
            con.commit()
            return codes
        finally:
            con.close()

    def verify(self, subject: str, code: str, *, recovery: bool = False) -> None:
        now = self._clock()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            try:
                row = con.execute("SELECT * FROM factors WHERE subject=?",
                                  (subject,)).fetchone()
                if row is None:
                    raise FactorRejected("subject not enrolled")
                if row["locked_until"] > now:
                    raise FactorRejected("factor locked",
                                         int(row["locked_until"] - now) + 1)
                if recovery:
                    self._use_recovery(con, subject, row, code, now)
                else:
                    self._check_totp(con, subject, row, code, now)
            except FactorRejected:
                con.commit()
                raise
            con.commit()
        finally:
            con.close()

    def _check_totp(self, con, subject, row, code, now) -> None:
        seed = self._fernet.decrypt(row["seed_enc"]).decode()
        step = self._match_step(seed, code, now)
        if step is None or step <= row["last_step"]:
            raise self._fail(con, subject, row, now)
        con.execute("UPDATE factors SET last_step=?, failed_count=0,"
                    " locked_until=0 WHERE subject=?", (step, subject))

    def _use_recovery(self, con, subject, row, code, now) -> None:
        digest = _digest(code)
        digests = json.loads(row["recovery_json"])
        if digest not in digests:
            raise self._fail(con, subject, row, now)
        digests.remove(digest)
        con.execute("UPDATE factors SET recovery_json=?, failed_count=0,"
                    " locked_until=0 WHERE subject=?",
                    (json.dumps(digests), subject))

    def _fail(self, con, subject, row, now) -> FactorRejected:
        fails = row["failed_count"] + 1
        locked_until, retry_after = 0.0, 0
        if fails >= _MAX_FAILS:
            fails, locked_until, retry_after = 0, now + _LOCK_SECS, _LOCK_SECS
        con.execute("UPDATE factors SET failed_count=?, locked_until=?"
                    " WHERE subject=?", (fails, locked_until, subject))
        return FactorRejected("invalid code", retry_after)

    def _match_step(self, seed: str, code: str, now: float) -> int | None:
        if not (isinstance(code, str) and len(code) == 6
                and code.isascii() and code.isdigit()):
            return None
        step = int(now) // _STEP
        try:
            totp = pyotp.TOTP(seed)
            for s in range(step - _WINDOW, step + _WINDOW + 1):
                if hmac.compare_digest(totp.at(s * _STEP), code):
                    return s
        except ValueError:  # malformed seed
            return None
        return None
