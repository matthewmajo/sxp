"""Portable, deterministic projection of selected fields from a read result."""
from __future__ import annotations

import re
from typing import Any, Dict

from .privacy import FieldRule, Reducer
from .types import SXPError

_MAX_INT = (1 << 53) - 1
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
_TOKEN = r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}(?![\s\S])"
_REJECTED = "RESULT_PROJECTION_REJECTED"


def _name(value: Any) -> bool:
    return isinstance(value, str) and _NAME.fullmatch(value) is not None


def _int(value: Any) -> bool:
    return (
        type(value) in (int, float)
        and -_MAX_INT <= value <= _MAX_INT
        and value == int(value)
    )


def _compile(rule: Any) -> FieldRule:
    if not isinstance(rule, dict):
        raise ValueError("Each projection field requires a rule object.")
    kind = rule.get("kind")
    if kind == "bool" and set(rule) == {"kind"}:
        return FieldRule("bool")
    if kind == "identifier" and set(rule) == {"kind"}:
        return FieldRule("regex", pattern=_TOKEN)
    if kind == "int" and set(rule) <= {"kind", "minimum", "maximum"}:
        lower, upper = rule.get("minimum", -_MAX_INT), rule.get("maximum", _MAX_INT)
        if _int(lower) and _int(upper) and lower <= upper:
            return FieldRule("int", min_value=int(lower), max_value=int(upper))
    if kind == "enum" and set(rule) == {"kind", "allowed"}:
        values = rule["allowed"]
        if isinstance(values, list) and values and all(
            isinstance(value, str) and re.fullmatch(_TOKEN, value) for value in values
        ):
            return FieldRule("enum", allowed=list(values))
    raise ValueError("Invalid projection field rule.")


class ResultProjection:
    """Compile a version 1 JSON projection for use with a read tool or fixture."""

    def __init__(self, config: Any, *, declassify: bool = False) -> None:
        if type(declassify) is not bool:
            raise ValueError("declassify must be a host boolean.")
        self.declassify = declassify
        if isinstance(config, dict) and config and all(_name(k) and isinstance(v, FieldRule) for k, v in config.items()):
            self._source = None
            self._fields = tuple(sorted(config))
            self._integers = frozenset(k for k, v in config.items() if v.kind == "int")
            self._reducer = Reducer(config)
            return
        if not isinstance(config, dict) or set(config) - {"version", "source", "fields"}:
            raise ValueError("Expected a version 1 projection object.")
        version = config.get("version")
        if not _int(version) or version != 1:
            raise ValueError("Unsupported result projection version.")
        source = config.get("source")
        if "source" in config and not _name(source):
            raise ValueError("Projection source must be a field name.")
        fields = config.get("fields")
        if not isinstance(fields, dict) or not fields or not all(_name(name) for name in fields):
            raise ValueError("Projection fields must be a nonempty object with valid names.")
        schema = {name: _compile(fields[name]) for name in sorted(fields)}
        self._source = source
        self._fields = tuple(schema)
        self._integers = frozenset(name for name, rule in schema.items() if rule.kind == "int")
        self._reducer = Reducer(schema)

    def project(self, result: Any) -> Dict[str, Any]:
        """Return only declared, validated fields. Errors contain no result values."""
        if self._source is not None:
            result = result.get(self._source) if type(result) is dict else None
        if type(result) is not dict or any(name not in result for name in self._fields):
            raise SXPError(_REJECTED, "Read result is missing the required projection fields.")
        selected = {name: result[name] for name in self._fields}
        for name in self._integers:
            if _int(selected[name]):
                selected[name] = int(selected[name])
        try:
            return self._reducer.extract(selected, lambda value: value)
        except SXPError:
            raise SXPError(_REJECTED, "Read result did not match the declared field rules.") from None

    def explain(self, result: Any) -> Dict[str, Any]:
        """Report a policy decision without disclosing data values."""
        try:
            self.project(result)
        except SXPError as error:
            return {"allowed": False, "code": error.code, "reason": error.message}
        return {"allowed": True, "fields": list(self._fields)}
