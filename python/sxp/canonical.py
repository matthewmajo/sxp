"""Deterministic canonical JSON serialization and SHA-256 hashing."""
from __future__ import annotations
import hashlib
import json
from typing import Any

_ENCODER = json.JSONEncoder(
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=False,
    allow_nan=False,
)


def canonical_json(value: Any) -> str:
    return _ENCODER.encode(value)


def canonical_bytes(value: Any) -> bytes:
    return _ENCODER.encode(value).encode("utf-8")


def raw_bytes_hash(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def content_hash(value: Any) -> str:
    return raw_bytes_hash(canonical_bytes(value))
