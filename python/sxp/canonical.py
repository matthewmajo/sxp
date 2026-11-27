"""Deterministic canonical JSON serialization and SHA-256 hashing."""
from __future__ import annotations
import hashlib
import json
import math
from typing import Any

_ENCODER = json.JSONEncoder(
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=False,
    allow_nan=False,
)


def _number(value: int | float) -> str:
    if isinstance(value, int):
        if abs(value) <= 2**53 - 1:
            return str(value)
        try:
            value = float(value)
        except OverflowError as exc:
            raise ValueError("Integer is outside the interoperable JSON range.") from exc
    if not math.isfinite(value):
        raise ValueError("Non-finite numbers are not allowed in canonical JSON.")
    if value == 0:
        return "0"
    mantissa, _, exponent = repr(abs(value)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits = (whole + fraction).rstrip("0")
    decimal_point = len(whole) + int(exponent or "0")
    sign = "-" if value < 0 else ""
    if 1e-6 <= abs(value) < 1e21:
        if decimal_point <= 0:
            return sign + "0." + "0" * -decimal_point + digits
        if decimal_point >= len(digits):
            return sign + digits.ljust(decimal_point, "0")
        return sign + digits[:decimal_point] + "." + digits[decimal_point:]
    significand = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
    return f"{sign}{significand}e{decimal_point - 1:+d}"


def _encode_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Invalid Unicode string in canonical JSON.") from exc
    return _ENCODER.encode(value)


def canonical_json(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return _ENCODER.encode(value)
    if isinstance(value, str):
        return _encode_string(value)
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        return "{" + ",".join(_encode_string(key) + ":" + canonical_json(value[key]) for key in sorted(value)) + "}"
    raise TypeError(f"Unsupported canonical JSON value: {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def raw_bytes_hash(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def content_hash(value: Any) -> str:
    return raw_bytes_hash(canonical_bytes(value))
