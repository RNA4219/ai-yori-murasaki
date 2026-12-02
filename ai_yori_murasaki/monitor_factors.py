"""追加認証のRustストアをPythonのモニターに接続する。"""
import time

from ._monitor_auth import FactorDb, Rejected, new_seed


class FactorRejected(Exception):
    """Invalid proof or locked factor; retry_after is seconds until unlock."""

    def __init__(self, message: str = "factor rejected", retry_after: int = 0):
        super().__init__(message)
        self.retry_after = int(retry_after)


class FactorStore:
    def __init__(self, path, key, *, clock=time.time):
        self._db = FactorDb(path, key.decode("ascii"))
        self._clock = clock

    def enrolled(self, subject) -> bool:
        return self._db.enrolled(subject)

    def confirm(self, subject, seed, code) -> list[str]:
        try:
            return self._db.confirm(subject, seed, code, self._clock())
        except Rejected as exc:
            raise FactorRejected(*exc.args) from None

    def verify(self, subject, code, *, recovery=False) -> None:
        try:
            self._db.verify(subject, code, recovery, self._clock())
        except Rejected as exc:
            raise FactorRejected(*exc.args) from None
