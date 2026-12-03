"""検証時点の案件一覧を、信頼済みルートへ原子的に公開する。"""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory

import ijson

from .jsonio import DataError, MAX_JSON_BYTES, MAX_JSON_DEPTH
from .monitor_inputs import file_stamp
from .monitor_summary import CampaignSummary, summarize_run
from .storage import ID_RE, Store, _is_reparse_stat, _safe_join, redaction_order

PAGE_SIZE = 50
_PROJECTION_VERSION = 5
_BLUE_CASE_FIELDS = ("campaign_id", "intent_id", "status", "created_at", "last_run_at")
_COUNT_FIELDS = ("finding_count", "finding_count_status", "verified_run_count", "unverified_run_count")


def _index_path(store: Store) -> Path:
    identity = hashlib.sha256(os.fsencode(os.path.normcase(str(store.workspace)))).hexdigest()
    return _safe_join(store.trusted_root, f"monitor-{identity}.sqlite")


def _catalog_hints(store: Store) -> dict:
    """大きな旧索引から、読めない実行の所属を調べるためのIDだけを残す。"""
    path = store._catalog_path()
    if not path.exists():
        return {}
    hints = {}
    def checked_events(stream):
        containers = []
        for prefix, kind, value in ijson.parse(stream):
            if not containers and (prefix, kind) != ("", "start_map"):
                raise DataError("invalid catalog root")
            if prefix == "runs" and kind not in {"map_key", "start_map", "end_map"}:
                raise DataError("invalid catalog runs")
            if kind in {"start_map", "start_array"}:
                if len(containers) > MAX_JSON_DEPTH:
                    raise DataError("catalog nesting exceeds limit")
                containers.append(set() if kind == "start_map" else None)
            elif kind == "map_key":
                keys = containers[-1]
                if value in keys:
                    raise DataError("duplicate catalog key")
                keys.add(value)
            elif kind in {"end_map", "end_array"}:
                containers.pop()
            yield prefix, kind, value
    try:
        with path.open("rb") as stream:
            for rid, entry in ijson.kvitems(checked_events(stream), "runs"):
                if not isinstance(entry, dict):
                    raise DataError("invalid catalog entry")
                hint = entry.get("campaign_id")
                if ID_RE.fullmatch(rid):
                    hints[rid] = hint if isinstance(hint, str) else ("?" if hint else None)
    except ijson.JSONError as exc:
        raise DataError("invalid catalog") from exc
    return hints


def _pack(part: CampaignSummary) -> str:
    from .server import _project_finding
    # 照合用の元のfinding_idは辞書のキーに残し、値は一覧で公開する項目だけを保存する。
    return json.dumps({
        "campaign": {k: part.campaign[k] for k in ("campaign_id", "intent_id", "status", "created_at")
                     if k in part.campaign},
        "snapshot_at": part.snapshot_at, "last_run_at": part.last_run_at,
        "verified_runs": part.verified_runs, "pending_runs": part.pending_runs,
        "csv_only_failures": part.csv_only_failures,
        "private_finding_ids": sorted(part.private_finding_ids),
        # 正規の題名（最長512文字）は表示前に切らず、現在の秘密値をマスクしてから抜粋する。
        "findings": {fid: _project_finding(value, limit=512) for fid, value in part.findings.items()},
    }, ensure_ascii=False)


def _include_part(summary, data):
    summary.include(CampaignSummary(**json.loads(data)))


def _combined_summary(parts):
    summary = CampaignSummary()
    for data in parts:
        _include_part(summary, data)
    return summary


def _needs_projection_refresh(data):
    # 旧run_cacheの簡略化された検知には、原典の識別情報と題名のマスク根拠が残っていない。
    part = json.loads(data)
    return bool(part["findings"]) and "private_finding_ids" not in part


def _blue_counts(cid, summary):
    from .server import _project_campaign
    row = _project_campaign(cid, summary.diagnostics_only(), "blue")
    return {key: row[key] for key in _COUNT_FIELDS}


def run_file_stamps(folder):
    try:
        info = folder.lstat()
    except FileNotFoundError:
        return []
    if _is_reparse_stat(info):
        return ["linked"]
    if not stat.S_ISDIR(info.st_mode):
        return []
    return [file_stamp(folder / "events.jsonl"), file_stamp(folder / "manifest.json")]


def needs_index(store):
    catalog = store._catalog_path()
    runs = store.workspace / "runs"
    return ((catalog.exists() and catalog.stat().st_size > MAX_JSON_BYTES) or
            (runs.is_dir() and next(islice(runs.iterdir(), 1000, None), None) is not None))


class _IndexSource:
    """既存の台帳検証、ファイル属性、表示区分別の集計を索引作成側と共有する。"""

    def __init__(self, store):
        self.store = store
        self.runs = _safe_join(store.workspace, "runs")
        self.objects = _safe_join(store.workspace, "objects")
        self._stamps = {}

    def catalog_stamp(self) -> str:
        return json.dumps(file_stamp(self.store._catalog_path()))

    def catalog_hints(self) -> dict:
        return _catalog_hints(self.store)

    def disk_runs(self) -> list[str]:
        try:
            entries = os.scandir(self.runs)
        except FileNotFoundError:
            return []
        with entries:
            return [entry.name for entry in entries if ID_RE.fullmatch(entry.name) and entry.is_dir()]

    def run_inputs(self, rid: str, hint) -> str:
        return json.dumps([hint, run_file_stamps(self.runs / rid)])

    def _refs_stamp(self, refs) -> str:
        stamps = {}
        for sha in sorted(refs):
            if sha not in self._stamps:
                self._stamps[sha] = file_stamp(self.objects / (sha + ".json"))
            stamps[sha] = self._stamps[sha]
        return json.dumps(stamps)

    def cached_objects(self, saved: str) -> str:
        return self._refs_stamp(json.loads(saved))

    def verify_run(self, rid: str, hint):
        refs: set = set()
        cid, part = summarize_run(self.store, rid, hint, refs, strict_io=True)
        return cid, self._refs_stamp(refs), _pack(part)

    new_summary = staticmethod(CampaignSummary)
    include_part = staticmethod(_include_part)
    needs_projection_refresh = staticmethod(_needs_projection_refresh)

    @staticmethod
    def case_fields(cid, summary):
        from .decision_view import series_position
        from .server import _campaign_fields

        fields = _campaign_fields(cid, summary)
        blue_counts = fields[1]
        if summary.private_finding_ids or summary.csv_only_failures:
            blue_counts = _campaign_fields(cid, summary.diagnostics_only(), "blue")[1]
        keys = ("finding_id", "severity", "title", "source")
        excerpt = [tuple(item.get(key) if isinstance(item.get(key), str) else None for key in keys)
                   for item in islice(summary.findings.values(), 4)]
        return fields, blue_counts, excerpt, series_position(summary.campaign)

    @staticmethod
    def checked_at() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def build_index(store: Store, *, full: bool = False) -> dict:
    from ._intake_index import build_monitor_index

    target = _index_path(store)
    store.trusted_root.mkdir(parents=True, exist_ok=True)

    with store.lock(), TemporaryDirectory(dir=store.trusted_root) as tmpdir:
        existing = target.exists()
        database = target if existing else Path(tmpdir) / "index.sqlite"

        total, stamp, was_full, checked, removed = build_monitor_index(
            database, full, _PROJECTION_VERSION, _IndexSource(store),
        )

        if not existing:
            os.replace(database, target)

    return {
        "total": total,
        "checked_at": stamp,
        "mode": "full" if was_full else "incremental",
        "rechecked_runs": checked,
        "removed_runs": removed,
    }


def read_page_json(store: Store, page: int, view: str) -> bytes | None:
    path = _index_path(store)
    if not path.exists():
        return None
    from ._intake_index import MonitorReader, StaleProjection

    from .monitor_detail import IndexUpdateRequired

    if any(not isinstance(secret, str) or not secret for secret in store.secrets):
        raise DataError("registered secrets must be nonempty strings")
    ordered = redaction_order(store.secrets)

    def legacy_counts(cid: str) -> str:
        parts = reader.legacy_parts(cid)
        if not parts or any(_needs_projection_refresh(part) for part in parts):
            raise IndexUpdateRequired("Blue の案件集計を更新してください")
        return json.dumps(_blue_counts(cid, _combined_summary(parts)))

    with closing(MonitorReader(path)) as reader:
        try:
            return reader.page_json(
                (page, PAGE_SIZE),
                view == "operator",
                ordered,
                _PROJECTION_VERSION,
                legacy_counts,
            )
        except StaleProjection as exc:
            raise IndexUpdateRequired(str(exc)) from exc


def read_page(store: Store, page: int, view: str) -> dict | None:
    data = read_page_json(store, page, view)
    if data is None:
        return None
    return json.loads(data)
