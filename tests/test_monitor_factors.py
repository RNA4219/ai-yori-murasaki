from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

try:
    import pyotp
except ImportError:
    pyotp = None

try:
    from cryptography.fernet import Fernet
except ImportError:
    Fernet = None

if pyotp is not None and Fernet is not None:
    from ai_yori_murasaki.monitor_factors import FactorRejected, FactorStore, new_seed
else:
    FactorRejected = None
    FactorStore = None
    new_seed = None


class _Clock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@unittest.skipIf(pyotp is None or Fernet is None, "pyotp and cryptography are required")
class FactorStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "factors.sqlite3"
        self.key = Fernet.generate_key()
        self.clock = _Clock()

    def _store(self) -> FactorStore:
        return FactorStore(self.path, self.key, clock=self.clock)

    def _enroll(self, store: FactorStore, subject: str = "alice"):
        seed = new_seed()
        code = pyotp.TOTP(seed).at(int(self.clock.now))
        codes = store.confirm(subject, seed, code)
        self.clock.advance(30)
        return seed, codes

    def test_legacy_python_factor_row_works_in_rust_store(self) -> None:
        import hashlib
        import json
        import sqlite3

        seed = pyotp.random_base32()
        fernet = Fernet(self.key)
        last_step = int(self.clock.now) // 30 - 1
        recovery_code = "RECOVERY-LEGACY-0001"
        normalized = recovery_code.strip().upper().replace("-", "")
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        recovery_json = json.dumps([digest])

        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS factors ("
                "subject TEXT PRIMARY KEY, seed_enc BLOB NOT NULL, last_step INTEGER NOT NULL,"
                "failed_count INTEGER NOT NULL, locked_until REAL NOT NULL,"
                "recovery_json TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO factors (subject, seed_enc, last_step, failed_count, locked_until, recovery_json)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    "alice",
                    fernet.encrypt(seed.encode("utf-8")),
                    last_step,
                    0,
                    0,
                    recovery_json,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        store = self._store()
        self.assertTrue(store.enrolled("alice"))

        current_code = pyotp.TOTP(seed).at(int(self.clock.now))
        store.verify("alice", current_code)

        store.verify("alice", recovery_code, recovery=True)
        with self.assertRaises(FactorRejected):
            store.verify("alice", recovery_code, recovery=True)

        conn = sqlite3.connect(self.path)
        try:
            row = conn.execute(
                "SELECT seed_enc, recovery_json FROM factors WHERE subject = ?",
                ("alice",),
            ).fetchone()
        finally:
            conn.close()
        self.assertIsNotNone(row)
        self.assertEqual(Fernet(self.key).decrypt(row[0]).decode("utf-8"), seed)
        self.assertEqual(json.loads(row[1]), [])

    def test_confirm_persists_across_stores(self) -> None:
        first = self._store()
        seed, _ = self._enroll(first, "alice")
        self.assertTrue(first.enrolled("alice"))
        second = self._store()
        self.assertTrue(second.enrolled("alice"))
        code = pyotp.TOTP(seed).at(int(self.clock.now))
        second.verify("alice", code)

    def test_wrong_then_correct_code(self) -> None:
        store = self._store()
        seed, _ = self._enroll(store, "alice")
        with self.assertRaises(FactorRejected) as ctx:
            store.verify("alice", "invalid")
        self.assertEqual(ctx.exception.retry_after, 0)
        code = pyotp.TOTP(seed).at(int(self.clock.now))
        store.verify("alice", code)

    def test_confirm_cannot_replace_enrollment(self) -> None:
        store = self._store()
        self._enroll(store, "alice")
        other_seed = new_seed()
        other_code = pyotp.TOTP(other_seed).at(int(self.clock.now))
        with self.assertRaises(FactorRejected):
            store.confirm("alice", other_seed, other_code)
        self.assertTrue(store.enrolled("alice"))

    def test_recovery_codes_single_use(self) -> None:
        store = self._store()
        _, codes = self._enroll(store, "alice")
        self.assertEqual(len(codes), 10)
        self.assertEqual(len(set(codes)), 10)
        for code in codes:
            store.verify("alice", code, recovery=True)
        for code in codes:
            with self.assertRaises(FactorRejected):
                store.verify("alice", code, recovery=True)

    def test_different_subject_cannot_use(self) -> None:
        store = self._store()
        self._enroll(store, "alice")
        with self.assertRaises(FactorRejected):
            store.verify("bob", "invalid")
        with self.assertRaises(FactorRejected):
            store.verify("bob", "invalid", recovery=True)

    def test_replayed_totp_step_denied(self) -> None:
        store = self._store()
        seed, _ = self._enroll(store, "alice")
        code = pyotp.TOTP(seed).at(int(self.clock.now))
        store.verify("alice", code)
        with self.assertRaises(FactorRejected):
            store.verify("alice", code)

    def test_failure_count_and_cooldown_across_restarts(self) -> None:
        store = self._store()
        seed, _ = self._enroll(store, "alice")
        for _ in range(4):
            with self.assertRaises(FactorRejected):
                store.verify("alice", "invalid")
        reopened = self._store()
        with self.assertRaises(FactorRejected) as ctx:
            reopened.verify("alice", "invalid")
        self.assertEqual(ctx.exception.retry_after, 900)
        self.clock.advance(901)
        code = pyotp.TOTP(seed).at(int(self.clock.now))
        reopened.verify("alice", code)

    def test_concurrent_recovery_verify_exactly_one_success(self) -> None:
        store = self._store()
        _, codes = self._enroll(store, "alice")
        code = codes[0]
        barrier = threading.Barrier(4)
        results: list[bool] = []
        lock = threading.Lock()

        def attempt() -> None:
            barrier.wait()
            try:
                store.verify("alice", code, recovery=True)
                outcome = True
            except FactorRejected:
                outcome = False
            with lock:
                results.append(outcome)

        threads = [threading.Thread(target=attempt) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results.count(True), 1)


if __name__ == "__main__":
    unittest.main()
