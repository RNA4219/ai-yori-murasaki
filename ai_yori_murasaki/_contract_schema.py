"""汎用の契約検証で使うローカルスキーマと形式検査。"""
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource

from .contracts import KINDS, _aware_datetime, _read_schema

FORMAT = FormatChecker()
for _format in ("date-time", "aym-timestamp"):
    FORMAT.checks(_format, raises=(ValueError, TypeError))(_aware_datetime)


def _no_retrieval(uri: str) -> Resource:
    raise NoSuchResource(ref=uri)


DOCUMENTS = {name: _read_schema(name) for name in ("common", *KINDS)}
for _schema in DOCUMENTS.values():
    Draft202012Validator.check_schema(_schema)
_REGISTRY = Registry(retrieve=_no_retrieval).with_resources(
    (doc["$id"], Resource.from_contents(doc)) for doc in DOCUMENTS.values()
)


def schema_error(kind, value):
    schema = {**DOCUMENTS["common"], "$ref": "#/$defs/seal"} if kind == "seal" else DOCUMENTS[kind]
    validator = Draft202012Validator(schema, registry=_REGISTRY, format_checker=FORMAT)
    return next(validator.iter_errors(value), None)
