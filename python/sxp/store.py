"""Content-Addressed Handle Store (REF) with single-pass SHA-256 hashing,
lazy L1 extraction, synced LRU eviction, ephemeral RAM-only isolation,
per-REF privacy ACLs, field slicing, L2 chunking, and right-to-erasure purge."""
from __future__ import annotations
from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass, field, replace
from functools import wraps
import hmac
import json
import os
import pathlib
import re
import secrets
import sqlite3
import tempfile
from threading import RLock
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Set, Tuple
from .canonical import canonical_bytes, raw_bytes_hash
from .privacy import DEFAULT_POLICY, Clearance, DataPolicy, _mask_pii
from .types import PrivacyViolationError, Provenance, SXPError, TaintLevel, now_ms

MAX_L0_PREVIEW_FIELDS = 5
MAX_L0_TEXT_CHARS = 180
MAX_L1_SCAN_ITEMS = 50
MAX_L1_DICT_KEYS = 64
_VALID_REF_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_CTRL_WS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_REF_RECORD_PREFIX = b"SXP-REF/1\n"
_PII_REF_RECORD_PREFIX = b"SXP-REF/2\n"


@dataclass(frozen=True, slots=True)
class RefHandle:
    ref_id: str
    short_id: str
    label: str
    taint: TaintLevel
    byte_size: int
    l0_summary: str
    policy: DataPolicy = field(default_factory=lambda: DEFAULT_POLICY)
    l0_keys: List[str] = field(default_factory=list)
    unprojected_fields: List[str] = field(default_factory=list)
    expires_at_ms: Optional[int] = None
    provenance: Optional[Provenance] = None
    created_at_ms: int = field(default_factory=now_ms)
    anomalies: List[str] = field(default_factory=list)

    def is_expired(self, current_ms: Optional[int] = None) -> bool:
        t = now_ms() if current_ms is None else current_ms
        if self.expires_at_ms is not None and t > self.expires_at_ms:
            return True
        if self.policy.ttl_ms is not None and t > (self.created_at_ms + self.policy.ttl_ms):
            return True
        return False

    def to_metadata(self) -> Dict[str, Any]:
        return {
            "ref_id": self.ref_id,
            "short_id": self.short_id,
            "label": self.label,
            "taint": self.taint.value,
            "byte_size": self.byte_size,
            "l0_summary": self.l0_summary,
            "policy": self.policy.to_dict(),
            "l0_keys": self.l0_keys,
            "unprojected_fields": self.unprojected_fields,
            "expires_at_ms": self.expires_at_ms,
            "provenance": self.provenance.to_dict() if self.provenance else None,
            "created_at_ms": self.created_at_ms,
            "anomalies": self.anomalies,
        }


def extract_l0(
    payload: Any,
    *,
    sender_l0_hint: Optional[str] = None,
    trust_sender_hint: bool = False,
    schema_keys: Optional[List[str]] = None,
    pii_fields: Sequence[str] = (),
) -> Tuple[str, List[str], List[str]]:
    """O(1) bounded deterministic L0 extraction (zero LLM calls, masks declared PII)."""
    l0_keys: List[str] = []
    unprojected_fields: List[str] = []
    pii_set = set(pii_fields) if pii_fields else ()

    if isinstance(payload, dict):
        all_keys = list(payload.keys())
        safe_keys = [k for k in all_keys if k not in pii_set] if pii_set else all_keys
        if schema_keys:
            chosen = [k for k in schema_keys if k in payload and k not in pii_set][:MAX_L0_PREVIEW_FIELDS]
        else:
            chosen = []
            for k in safe_keys[:MAX_L1_DICT_KEYS]:
                v = payload[k]
                if isinstance(v, (str, int, float, bool)) and (not isinstance(v, str) or len(v) <= 64):
                    chosen.append(k)
                    if len(chosen) == MAX_L0_PREVIEW_FIELDS:
                        break
            if not chosen:
                chosen = safe_keys[:MAX_L0_PREVIEW_FIELDS]

        l0_keys = chosen
        if len(all_keys) > len(chosen):
            chosen_set = set(chosen)
            unprojected_fields = [k for k in all_keys if k not in chosen_set]

        parts = []
        for k in chosen:
            v = payload[k]
            if isinstance(v, (dict, list)):
                v_str = f"<{type(v).__name__}:{len(v)}>"
            else:
                s = _CTRL_WS_RE.sub(" ", str(v)).strip()
                v_str = s if len(s) <= 48 else s[:45] + "..."
            parts.append(f"{k}={v_str}")
        auto_summary = f"object({len(all_keys)} keys): " + ", ".join(parts) if parts else f"object({len(all_keys)} keys)"
    elif isinstance(payload, list):
        sample = payload[:MAX_L1_SCAN_ITEMS]
        item_types = sorted({type(x).__name__ for x in sample})
        sample_keys = sorted(sample[0].keys())[:6] if sample and isinstance(sample[0], dict) else []
        extra = f", item_keys={sample_keys}" if sample_keys else ""
        auto_summary = f"list({len(payload)} items, types={item_types}{extra})"
    elif isinstance(payload, str):
        clipped = _CTRL_WS_RE.sub(" ", payload[: MAX_L0_TEXT_CHARS + 32]).strip()
        if len(clipped) > MAX_L0_TEXT_CHARS:
            clipped = clipped[: MAX_L0_TEXT_CHARS - 3] + "..."
        auto_summary = f"text({len(payload)} chars): {clipped}"
    else:
        auto_summary = f"{type(payload).__name__}: {payload}"

    summary = sender_l0_hint if (trust_sender_hint and sender_l0_hint) else auto_summary
    return summary, l0_keys, unprojected_fields


def build_l1_view(payload: Any, *, pii_fields: Sequence[str] = ()) -> Dict[str, Any]:
    """Lazily build compact L1 view only when inspect(view='fields') or auto-inline needs it."""
    pii_set = set(pii_fields) if pii_fields else ()
    if isinstance(payload, dict):
        all_keys = list(payload.keys())
        l1_fields: Dict[str, Any] = {}
        for k in all_keys[:MAX_L1_DICT_KEYS]:
            if k in pii_set:
                l1_fields[k] = "[PII_REDACTED]"
                continue
            v = payload[k]
            if isinstance(v, (int, float, bool, type(None))):
                l1_fields[k] = v
            elif isinstance(v, str) and len(v) <= 240:
                l1_fields[k] = v
            elif isinstance(v, list) and len(v) <= 5 and all(isinstance(x, (str, int, float, bool, type(None))) for x in v):
                l1_fields[k] = v
            else:
                l1_fields[k] = f"<{type(v).__name__}:{len(v)}>"
        return {"kind": "object", "key_count": len(all_keys), "keys": all_keys, "fields": l1_fields}
    if isinstance(payload, list):
        sample = payload[:MAX_L1_SCAN_ITEMS]
        item_types = sorted({type(x).__name__ for x in sample})
        sample_keys = sorted(sample[0].keys())[:6] if sample and isinstance(sample[0], dict) else []
        return {"kind": "list", "count": len(payload), "item_types": item_types, "sample_keys": sample_keys, "preview_items": payload[:3]}
    if isinstance(payload, str):
        return {"kind": "text", "char_count": len(payload), "line_count": payload.count("\n") + 1, "head": payload[:512]}
    return {"kind": type(payload).__name__, "value": payload}


def extract_deterministic_l0_l1(
    payload: Any,
    *,
    sender_l0_hint: Optional[str] = None,
    trust_sender_hint: bool = False,
    schema_keys: Optional[List[str]] = None,
    pii_fields: Sequence[str] = (),
) -> Tuple[str, List[str], List[str], Dict[str, Any]]:
    summary, l0_keys, unprojected = extract_l0(
        payload, sender_l0_hint=sender_l0_hint, trust_sender_hint=trust_sender_hint, schema_keys=schema_keys, pii_fields=pii_fields
    )
    return summary, l0_keys, unprojected, build_l1_view(payload, pii_fields=pii_fields)


class BlobBackend(Protocol):
    def put_raw(self, ref_id: str, raw: bytes) -> None: ...
    def get_raw(self, ref_id: str) -> Optional[bytes]: ...
    def has(self, ref_id: str) -> bool: ...
    def delete(self, ref_id: str) -> bool: ...


class MemoryBackend:
    """Bounded LRU zero-copy in-memory store with synced eviction notifications."""

    def __init__(self, *, max_bytes: Optional[int] = None, max_items: Optional[int] = None) -> None:
        self.max_bytes = max_bytes
        self.max_items = max_items
        self._blobs: OrderedDict[str, bytes] = OrderedDict()
        self._protected = set()
        self._objects: Dict[str, Any] = {}
        self._current_bytes: int = 0
        self.evictions: int = 0
        self._on_evict: Optional[Callable[[str], None]] = None

    def _evict_if_needed(self) -> None:
        while self._blobs and (
            (self.max_items is not None and len(self._blobs) > self.max_items)
            or (self.max_bytes is not None and self._current_bytes > self.max_bytes)
        ):
            old_id = next((ref for ref in self._blobs if ref not in self._protected), None)
            if old_id is None:
                break
            old_raw = self._blobs.pop(old_id)
            self._current_bytes -= len(old_raw)
            self._objects.pop(old_id, None)
            self.evictions += 1
            if self._on_evict is not None:
                self._on_evict(old_id)

    def put_object(self, ref_id: str, obj: Any, raw: bytes) -> None:
        if ref_id in self._blobs:
            self._blobs.move_to_end(ref_id)
            return
        self._blobs[ref_id] = raw
        self._objects[ref_id] = obj
        self._current_bytes += len(raw)
        self._evict_if_needed()

    def get_object(self, ref_id: str) -> Any:
        if ref_id in self._blobs:
            self._blobs.move_to_end(ref_id)
        return self._objects.get(ref_id)

    def put_raw(self, ref_id: str, raw: bytes) -> None:
        if ref_id in self._blobs:
            self._blobs.move_to_end(ref_id)
            return
        self._blobs[ref_id] = raw
        self._current_bytes += len(raw)
        self._evict_if_needed()

    def get_raw(self, ref_id: str) -> Optional[bytes]:
        raw = self._blobs.get(ref_id)
        if raw is not None:
            self._blobs.move_to_end(ref_id)
        return raw

    def has(self, ref_id: str) -> bool:
        return ref_id in self._blobs

    def delete(self, ref_id: str) -> bool:
        raw = self._blobs.pop(ref_id, None)
        self._objects.pop(ref_id, None)
        if raw is not None:
            self._current_bytes -= len(raw)
            return True
        return False

    @property
    def total_bytes(self) -> int:
        return self._current_bytes


class FileBackend:
    def __init__(self, directory: str | os.PathLike[str] = ".sxp-refs") -> None:
        self.root = pathlib.Path(directory)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path_for(self, ref_id: str) -> pathlib.Path:
        if not isinstance(ref_id, str) or not _VALID_REF_ID_RE.fullmatch(ref_id):
            raise ValueError(f"Invalid content-addressed ref_id: {ref_id!r}")
        hex_part = ref_id[7:]
        shard = self.root / hex_part[:2]
        shard.mkdir(parents=True, exist_ok=True)
        return shard / hex_part

    def put_raw(self, ref_id: str, raw: bytes) -> None:
        target = self._path_for(ref_id)
        if target.exists():
            return
        fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def get_raw(self, ref_id: str) -> Optional[bytes]:
        target = self._path_for(ref_id)
        return target.read_bytes() if target.exists() else None

    def has(self, ref_id: str) -> bool:
        return self._path_for(ref_id).exists()

    def delete(self, ref_id: str) -> bool:
        target = self._path_for(ref_id)
        if target.exists():
            target.unlink()
            return True
        return False


class SQLiteBackend:
    def __init__(self, db_path: str | os.PathLike[str] = "sxp.sqlite") -> None:
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("CREATE TABLE IF NOT EXISTS refs (ref_id TEXT PRIMARY KEY, raw BLOB NOT NULL)")
        self._conn.commit()

    def put_raw(self, ref_id: str, raw: bytes) -> None:
        self._conn.execute("INSERT OR IGNORE INTO refs (ref_id, raw) VALUES (?, ?)", (ref_id, raw))
        self._conn.commit()

    def get_raw(self, ref_id: str) -> Optional[bytes]:
        row = self._conn.execute("SELECT raw FROM refs WHERE ref_id = ?", (ref_id,)).fetchone()
        return bytes(row[0]) if row else None

    def has(self, ref_id: str) -> bool:
        row = self._conn.execute("SELECT 1 FROM refs WHERE ref_id = ?", (ref_id,)).fetchone()
        return row is not None

    def delete(self, ref_id: str) -> bool:
        cur = self._conn.execute("DELETE FROM refs WHERE ref_id = ?", (ref_id,))
        self._conn.commit()
        return cur.rowcount > 0

    def close(self) -> None:
        self._conn.close()


def _store_locked(method):
    @wraps(method)
    def locked(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return locked


class HandleStore:
    def __init__(self, backend: Optional[BlobBackend] = None, *, pii_identity_key: Optional[bytes] = None) -> None:
        if pii_identity_key is not None and len(pii_identity_key) < 32:
            raise ValueError("pii_identity_key requires at least 32 bytes.")
        self._pii_identity_key = bytes(pii_identity_key) if pii_identity_key is not None else secrets.token_bytes(32)
        self.backend: BlobBackend = backend if backend is not None else MemoryBackend()
        self._requires_pii_key = pii_identity_key is None and not isinstance(self.backend, MemoryBackend)
        if isinstance(self.backend, MemoryBackend):
            self.backend._on_evict = self._drop_index_entry
        self._ephemeral_ram = MemoryBackend(max_items=getattr(self.backend, "max_items", None), max_bytes=getattr(self.backend, "max_bytes", None))
        self._ephemeral_ram._on_evict = self._drop_index_entry
        self._pipe_values = MemoryBackend(max_bytes=16 * 1024 * 1024, max_items=256)
        self._handles: Dict[str, RefHandle] = {}
        self._short_to_full: Dict[str, str] = {}
        self._l1_cache: Dict[str, Dict[str, Any]] = {}
        self._by_short: Dict[str, RefHandle] = {}
        self._ref_shorts: Dict[str, Dict[str, None]] = {}
        self._reserved_shorts: Set[str] = set()
        self._counter = 0
        self._lock = RLock()

    def _empty_sibling(self):
        return HandleStore(MemoryBackend(max_items=getattr(self.backend, "max_items", None),
                                         max_bytes=getattr(self.backend, "max_bytes", None)), pii_identity_key=self._pii_identity_key)

    @_store_locked
    def _reserve_alias(self, alias):
        if alias in self._short_to_full or alias in self._reserved_shorts:
            raise ValueError("Checkpoint alias already occupied")
        self._counter = max(self._counter, int(alias.removeprefix("REF#")))
        self._reserved_shorts.add(alias)
        return alias

    @_store_locked
    def reserve_short_id(self) -> str:
        """Allocate a `REF#N` alias that stays unreadable until `put(short_id=...)` binds it to a real result."""
        self._counter += 1
        short_id = f"REF#{self._counter}"
        self._reserved_shorts.add(short_id)
        return short_id

    @_store_locked
    def release_short_id(self, short_id: str) -> None:
        """Forget a reservation that will never be bound. The alias becomes an ordinary unknown reference."""
        self._reserved_shorts.discard(short_id)

    def _refuse_pending(self, ref_or_short: str) -> None:
        if ref_or_short in self._reserved_shorts:
            raise SXPError("REF_PENDING", "This reference has no result yet.", "Inspect it for status and retry once it completes.")

    @_store_locked
    def _protect(self, refs):
        for backend in (self.backend, self._ephemeral_ram, self._pipe_values):
            if isinstance(backend, MemoryBackend):
                backend._protected = set(refs)

    def _drop_index_entry(self, ref_id: str) -> None:
        self._pipe_values.delete(ref_id)
        self._handles.pop(ref_id, None)
        for alias in self._ref_shorts.pop(ref_id, {}):
            self._drop_alias(alias)
        self._l1_cache.pop(ref_id, None)

    def _drop_alias(self, alias: str) -> None:
        self._short_to_full.pop(alias, None)
        self._by_short.pop(alias, None)
        self._l1_cache.pop(alias, None)

    def _check_write_policy(self, policy: DataPolicy) -> None:
        if self._requires_pii_key and policy.pii_fields and not policy.ephemeral:
            raise ValueError("Persistent PII references require an explicit pii_identity_key.")

    def put(
        self,
        payload: Any,
        *,
        label: str = "artifact",
        taint: TaintLevel = TaintLevel.TRUSTED_DATA,
        policy: Optional[DataPolicy] = None,
        provenance: Optional[Provenance] = None,
        expires_at_ms: Optional[int] = None,
        sender_l0_hint: Optional[str] = None,
        schema_keys: Optional[List[str]] = None,
        l1_override: Optional[Dict[str, Any]] = None,
        retain_for_pipe: bool = False,
        short_id: Optional[str] = None,
    ) -> RefHandle:
        eff_policy = DataPolicy.from_dict((DEFAULT_POLICY if policy is None else policy).to_dict())
        self._check_write_policy(eff_policy)
        pii_fields = set(eff_policy.pii_fields)
        created_at_ms = now_ms()
        if eff_policy.ttl_ms is not None:
            deadline = created_at_ms + eff_policy.ttl_ms
            expires_at_ms = deadline if expires_at_ms is None else min(deadline, expires_at_ms)
        record = {
            "payload": payload, "policy": eff_policy.to_dict(),
            "taint": taint.value, "expires_at_ms": expires_at_ms,
        }
        prefix = _REF_RECORD_PREFIX
        original = payload if pii_fields and retain_for_pipe else None
        if pii_fields:
            prefix = _PII_REF_RECORD_PREFIX
            record["pii_tag"] = hmac.digest(self._pii_identity_key, prefix + canonical_bytes(record), "sha256").hex()
            record["payload"] = _mask_pii(payload, pii_fields)
            sender_l0_hint = None
            l1_override = None
        record_bytes = canonical_bytes(record)
        raw = prefix + record_bytes
        ref_id = raw_bytes_hash(raw)
        payload = json.loads(record_bytes)["payload"]

        trust_hint = taint != TaintLevel.UNTRUSTED_DATA
        l0_summary, l0_keys, unprojected = extract_l0(
            payload,
            sender_l0_hint=sender_l0_hint,
            trust_sender_hint=trust_hint,
            schema_keys=schema_keys,
            pii_fields=eff_policy.pii_fields,
        )

        anomalies: List[str] = []
        if unprojected and not (l1_override is not None and trust_hint):
            anomalies.append(
                f"{len(unprojected)} unprojected field(s) in L1 ({', '.join(unprojected[:4])}"
                + ("..." if len(unprojected) > 4 else "")
                + ")"
            )
        if sender_l0_hint and not trust_hint:
            anomalies.append("Sender L0 summary ignored (untrusted peer); receiver extracted L0 deterministically.")

        byte_size = len(canonical_bytes(payload))
        cached_view = deepcopy(l1_override) if l1_override is not None and trust_hint else None
        with self._lock:
            if short_id is not None and short_id not in self._reserved_shorts:
                raise ValueError("short_id must be an alias reserved by reserve_short_id().")
            if original is not None:
                self._pipe_values.put_raw(ref_id, canonical_bytes(original))
            if eff_policy.ephemeral:
                self._ephemeral_ram.put_object(ref_id, payload, raw)
            elif isinstance(self.backend, MemoryBackend):
                self.backend.put_object(ref_id, payload, raw)
            else:
                self.backend.put_raw(ref_id, raw)

            if short_id is None:
                self._counter += 1
                short_id = f"REF#{self._counter}"
            else:
                self._reserved_shorts.discard(short_id)

            handle = RefHandle(
                ref_id=ref_id,
                short_id=short_id,
                label=label,
                taint=taint,
                byte_size=byte_size,
                l0_summary=l0_summary,
                policy=eff_policy,
                l0_keys=l0_keys,
                unprojected_fields=unprojected,
                expires_at_ms=expires_at_ms,
                provenance=provenance,
                created_at_ms=created_at_ms,
                anomalies=anomalies,
            )
            if not (self._ephemeral_ram if eff_policy.ephemeral else self.backend).has(ref_id):
                self._short_to_full.pop(short_id, None)
                return handle
            aliases = self._ref_shorts.setdefault(ref_id, {})
            if len(aliases) >= 256:
                oldest = next(iter(aliases))
                del aliases[oldest]
                self._drop_alias(oldest)
            aliases[short_id] = None
            self._by_short[short_id] = handle
            self._short_to_full[short_id] = ref_id
            self._handles[ref_id] = handle
            if l1_override is not None and trust_hint:
                self._l1_cache[short_id] = cached_view
            else:
                self._l1_cache.pop(ref_id, None)  # Lazy L1: built on demand only!
            return handle

    @_store_locked
    def resolve_id(self, ref_or_short: str) -> str:
        return self._short_to_full.get(ref_or_short, ref_or_short)

    @_store_locked
    def get_handle(self, ref_or_short: str) -> Optional[RefHandle]:
        ref_id = self.resolve_id(ref_or_short)
        handle = self._by_short.get(ref_or_short) or self._handles.get(ref_id)
        if handle is not None:
            if not handle.policy.ephemeral and not isinstance(self.backend, MemoryBackend) and not self.backend.has(ref_id):
                self._drop_index_entry(ref_id)
                return None
            return handle
        if not _VALID_REF_ID_RE.fullmatch(ref_id):
            return None
        raw = self.backend.get_raw(ref_id)
        if raw is None:
            return None
        record = self._decode_record(ref_id, raw)
        if record is None:
            return None
        policy = DataPolicy.from_dict(record["policy"])
        payload = record["payload"]
        summary, keys, unprojected = extract_l0(payload, pii_fields=policy.pii_fields)
        return RefHandle(
            ref_id, ref_id, "artifact", TaintLevel(record["taint"]), len(canonical_bytes(payload)),
            summary, policy, keys, unprojected, record["expires_at_ms"],
        )

    @staticmethod
    def _decode_record(ref_id: str, raw: bytes) -> Optional[Dict[str, Any]]:
        if raw.startswith((_REF_RECORD_PREFIX, _PII_REF_RECORD_PREFIX)):
            if raw_bytes_hash(raw) != ref_id:
                raise ValueError("REF integrity mismatch.")
            return json.loads(raw[len(_REF_RECORD_PREFIX):])
        return None

    @_store_locked
    def _set_provenance(self, handle: RefHandle, provenance: Provenance) -> RefHandle:
        updated = replace(handle, provenance=provenance)
        if self._handles.get(handle.ref_id) is handle:
            self._handles[handle.ref_id] = updated
        if handle.short_id in self._by_short:
            self._by_short[handle.short_id] = updated
        return updated

    def _check_acl(self, ref_id: str, clearance: Optional[Clearance], context_label: str = "reader") -> Optional[RefHandle]:
        handle = self.get_handle(ref_id)
        if handle is not None:
            if handle.is_expired():
                raise KeyError(f"REF has expired: {ref_id}")
            if clearance is not None:
                clearance.permits(handle.policy, context_label=context_label)
        elif clearance is not None and self.backend.has(ref_id):
            raise PrivacyViolationError("Legacy REF has no stored security policy.")
        return handle

    @_store_locked
    def inspect(
        self,
        ref_or_short: str,
        view: str = "l0",
        *,
        clearance: Optional[Clearance] = None,
        keys: Optional[List[str]] = None,
        offset: int = 0,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        self._refuse_pending(ref_or_short)
        ref_id = self.resolve_id(ref_or_short)
        handle = self._check_acl(ref_or_short, clearance, context_label=f"inspect({ref_or_short})")
        norm_view = view.lower()

        if norm_view in ("fields", "l1"):
            if keys:
                raw_obj = self.get_l2(ref_id, clearance=clearance)
                pii_set = set(handle.policy.pii_fields) if handle else ()
                sliced = {
                    k: ("[PII_REDACTED]" if k in pii_set else raw_obj[k])
                    for k in keys
                    if isinstance(raw_obj, dict) and k in raw_obj
                }
                data_out: Any = {"kind": "object_slice", "requested_keys": keys, "fields": sliced}
            else:
                l1 = self._l1_cache.get(handle.short_id if handle else ref_id)
                if l1 is None:
                    raw_obj = self.get_l2(ref_id, clearance=clearance)
                    l1 = build_l1_view(raw_obj, pii_fields=handle.policy.pii_fields if handle else ())
                    if handle is not None:
                        self._l1_cache[handle.short_id] = l1
                data_out = deepcopy(l1)
            return {
                "ref": handle.short_id if handle else ref_id,
                "ref_id": ref_id,
                "view": "l1",
                "taint": handle.taint.value if handle else TaintLevel.UNTRUSTED_DATA.value,
                "policy": handle.policy.to_dict() if handle else DEFAULT_POLICY.to_dict(),
                "data": data_out,
                "provenance": handle.provenance.to_dict() if (handle and handle.provenance) else None,
            }

        if norm_view in ("raw", "l2"):
            raw_val = self.get_l2(ref_id, clearance=clearance)
            if limit is not None or offset > 0:
                if isinstance(raw_val, list):
                    end = None if limit is None else offset + limit
                    return {"ref": handle.short_id if handle else ref_id, "ref_id": ref_id, "view": "l2_chunk", "offset": offset, "total_items": len(raw_val), "data": raw_val[offset:end]}
                if isinstance(raw_val, str):
                    end = None if limit is None else offset + limit
                    return {"ref": handle.short_id if handle else ref_id, "ref_id": ref_id, "view": "l2_chunk", "offset": offset, "total_chars": len(raw_val), "data": raw_val[offset:end]}
            return {
                "ref": handle.short_id if handle else ref_id,
                "ref_id": ref_id,
                "view": "l2",
                "taint": handle.taint.value if handle else TaintLevel.UNTRUSTED_DATA.value,
                "policy": handle.policy.to_dict() if handle else DEFAULT_POLICY.to_dict(),
                "data": raw_val,
            }

        if handle is None:
            raw_obj = self.get_l2(ref_id, clearance=clearance)
            summary, _, _ = extract_l0(raw_obj)
            return {"ref_id": ref_id, "view": "l0", "summary": summary}
        return {"view": "l0", **deepcopy(handle.to_metadata())}

    @_store_locked
    def _pipe_input(self, ref, clearance):
        handle = self._check_acl(ref, clearance, "reference sink")
        if handle is None:
            raise SXPError("UNKNOWN_REF", "Missing reference")
        if handle.policy.pii_fields:
            raw = self._pipe_values.get_raw(handle.ref_id)
            if raw is None:
                raise SXPError("UNKNOWN_REF", "Private payload unavailable")
            return json.loads(raw)
        return self.get_l2(ref, clearance=clearance)

    @_store_locked
    def get_l2(self, ref_or_short: str, *, clearance: Optional[Clearance] = None) -> Any:
        self._refuse_pending(ref_or_short)
        ref_id = self.resolve_id(ref_or_short)
        self._check_acl(ref_id, clearance, context_label=f"read({ref_or_short})")
        if self._ephemeral_ram.has(ref_id):
            obj = self._ephemeral_ram.get_object(ref_id)
            if obj is not None:
                return deepcopy(obj)
            raw_eph = self._ephemeral_ram.get_raw(ref_id)
            assert raw_eph is not None
            return self._decode_record(ref_id, raw_eph)["payload"]
        if isinstance(self.backend, MemoryBackend):
            obj = self.backend.get_object(ref_id)
            if obj is not None:
                return deepcopy(obj)
        raw = self.backend.get_raw(ref_id)
        if raw is None:
            raise KeyError(f"REF not found in store: {ref_id}")
        record = self._decode_record(ref_id, raw)
        return record["payload"] if record is not None else json.loads(raw)

    @_store_locked
    def purge(self, ref_or_short: str) -> bool:
        ref_id = self.resolve_id(ref_or_short)
        existed = ref_id in self._handles
        self._drop_index_entry(ref_id)
        d1 = self._ephemeral_ram.delete(ref_id)
        d2 = self.backend.delete(ref_id)
        return bool(existed or d1 or d2)

    @_store_locked
    def sweep_expired(self, current_ms: Optional[int] = None) -> List[str]:
        t = now_ms() if current_ms is None else current_ms
        expired = [rid for rid, h in list(self._handles.items()) if h.is_expired(t)]
        for rid in expired:
            self.purge(rid)
        return expired

    @_store_locked
    def all_handles(self, *, include_ephemeral: bool = True) -> List[RefHandle]:
        if include_ephemeral:
            return list(self._handles.values())
        return [h for h in self._handles.values() if not h.policy.ephemeral]
