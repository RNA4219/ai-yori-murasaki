"""モニターの台帳読み取りに使う、ローカルの証跡スキーマ検証。"""
import jsonschema_rs

from .contracts import _monitor_timestamp, _read_schema, validate
from .jsonio import canonical


def _reject_external(uri: str):
    raise ValueError("external schema retrieval is disabled")


_common = _read_schema("common")
_event = _read_schema("evidence_event")
_registry = jsonschema_rs.Registry([(_common["$id"], _common)], retriever=_reject_external)
for _schema in (_common, _event):
    jsonschema_rs.meta.validate(_schema, registry=_registry)
_validator = jsonschema_rs.Draft202012Validator(
    _event, registry=_registry, retriever=_reject_external,
    validate_formats=True,
    formats={"aym-timestamp": _monitor_timestamp},
)


def validate_monitor_event(event: dict) -> None:
    canonical(event)
    try:
        if _validator.is_valid(event):
            return
    except (OverflowError, ValueError):
        # ネイティブ側で表現できない値にも元の契約を適用する。
        pass
    validate("evidence_event", event)
