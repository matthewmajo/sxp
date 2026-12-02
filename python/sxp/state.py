"""Minimal pluggable StateStore for durable cumulative HardRails, leases, and replay nonces."""
from __future__ import annotations
from collections import OrderedDict
import json
import math
import os
import sqlite3
import threading
import uuid
from typing import Any, Dict, List, Optional, Protocol, Tuple
from .types import WireError, now_ms

# Sized so the default 300 s replay window holds about 218 envelopes a second before it fails closed.
DEFAULT_MAX_NONCES = 65_536


class StateStore(Protocol):
    """Pluggable state.

    `check_and_mark_nonce` may raise `WireError("REPLAY_CAPACITY_EXCEEDED")` when it cannot remember another live
    ID. A store must never forget a live ID to make room: failing closed is the contract.
    """

    def get(self, key: str) -> Optional[Any]: ...
    def set(self, key: str, value: Any, *, ttl_ms: Optional[int] = None) -> None: ...
    def delete(self, key: str) -> bool: ...
    def replace_if_equal(self, key: str, expected: Any, value: Any) -> bool: ...
    def incr_atomic(self, key: str, delta: float) -> float: ...
    def reserve_if_under(self, key: str, delta: float, limit: float, *, ttl_ms: Optional[int] = None) -> Tuple[bool, float]: ...
    def check_and_mark_nonce(self, nonce: str, *, ttl_ms: int = 300_000, current_ms: Optional[int] = None) -> bool: ...


class LedgerStateStore(StateStore, Protocol):
    """Extended store contract. Kernel integrations can also use the v2 generic CAS and reservation methods."""
    def reserve_grant_spend(self, grant_id: str, delta: float, ceiling: float) -> Tuple[bool, float]: ...
    def consume_preview_lease(self, lease_id: str, expected: Any) -> bool: ...


class ScannableStateStore(StateStore, Protocol):
    """A `StateStore` that can also list live keys by prefix. This is optional, so a custom store need not have it.

    With it, `AgentKernel.uncertain_spend()` finds unreconciled held-spend receipts after a restart. Without it, a
    kernel lists only the receipts it issued itself. `MemoryStateStore` and `SQLiteStateStore` both provide it.
    """

    def scan_prefix(self, prefix: str) -> List[Tuple[str, Any]]: ...


class LedgerStore:
    """Convenience operations over the atomic v2 StateStore primitives."""

    def reserve_grant_spend(self, grant_id: str, delta: float, ceiling: float) -> Tuple[bool, float]:
        return self.reserve_if_under("grant-spend:" + grant_id, delta, ceiling)

    def consume_preview_lease(self, lease_id: str, expected: Any) -> bool:
        return self.replace_if_equal("lease:" + lease_id, expected, None)


class MemoryStateStore(LedgerStore):
    """Zero-overhead thread-safe in-memory StateStore (default).

    Replay nonces are bounded by `max_nonces`. When the store is full of IDs that are still inside their TTL it
    raises `REPLAY_CAPACITY_EXCEEDED` instead of forgetting one, because a forgotten ID can be replayed.
    """

    def __init__(self, *, max_nonces: int = DEFAULT_MAX_NONCES) -> None:
        if type(max_nonces) is not int or max_nonces < 1:
            raise ValueError("max_nonces must be a positive integer.")
        self.max_nonces = max_nonces
        self._data: Dict[str, tuple[Any, Optional[int]]] = {}
        self._nonces: OrderedDict[str, int] = OrderedDict()  # envelope ID -> expiry
        self._earliest_nonce_expiry = math.inf  # a lower bound, so a full store is not rescanned while nothing can have expired
        self._lock = threading.Lock()

    def _make_room(self, key: str, t: int) -> None:
        if len(self._data) >= 4096 and key not in self._data:
            self._data = {k: pair for k, pair in self._data.items() if pair[1] is None or pair[1] >= t}
            if len(self._data) >= 4096 and key.startswith("lease:") and sum(k.startswith("lease:") for k in self._data) >= 4096:
                raise ValueError("Too many outstanding previews.")

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            val, exp = entry
            if exp is not None and now_ms() > exp:
                self._data.pop(key, None)
                return None
            return val

    def set(self, key: str, value: Any, *, ttl_ms: Optional[int] = None) -> None:
        exp = None if ttl_ms is None else now_ms() + ttl_ms
        with self._lock:
            self._make_room(key, now_ms())
            self._data[key] = (value, exp)

    def delete(self, key: str) -> bool:
        with self._lock:
            return self._data.pop(key, None) is not None

    def scan_prefix(self, prefix: str) -> List[Tuple[str, Any]]:
        """Live `(key, value)` pairs whose key starts with `prefix`, in key order. Read-only."""
        t = now_ms()
        with self._lock:
            return sorted(
                ((key, value) for key, (value, exp) in self._data.items() if key.startswith(prefix) and (exp is None or t <= exp)),
                key=lambda pair: pair[0],
            )

    def replace_if_equal(self, key: str, expected: Any, value: Any) -> bool:
        with self._lock:
            entry = self._data.get(key)
            if entry is None or entry[0] != expected or (entry[1] is not None and now_ms() > entry[1]):
                return False
            if value is None:
                del self._data[key]
            else:
                self._data[key] = (value, entry[1])
            return True

    def incr_atomic(self, key: str, delta: float) -> float:
        with self._lock:
            entry = self._data.get(key)
            if entry is not None and entry[1] is not None and now_ms() > entry[1]:
                entry = None
            if entry is None and delta <= 0:
                return 0.0
            self._make_room(key, now_ms())
            cur = float(entry[0]) if entry is not None else 0.0
            nxt = max(0.0, cur + float(delta))
            self._data[key] = (nxt, entry[1] if entry else None)
            return nxt

    def reserve_if_under(self, key: str, delta: float, limit: float, *, ttl_ms: Optional[int] = None) -> Tuple[bool, float]:
        if delta < 0 or not math.isfinite(delta) or not math.isfinite(limit):
            raise ValueError("Reservations require finite values and a nonnegative increment.")
        with self._lock:
            t = now_ms()
            entry = self._data.get(key)
            if entry is not None and entry[1] is not None and t > entry[1]:
                entry = None
            cur = float(entry[0]) if entry is not None else 0.0
            projected = cur + float(delta)
            if projected > limit:
                return False, projected
            exp = entry[1] if entry is not None else (None if ttl_ms is None else t + ttl_ms)
            self._make_room(key, t)
            self._data[key] = (projected, exp)
            return True, projected

    def check_and_mark_nonce(self, nonce: str, *, ttl_ms: int = 300_000, current_ms: Optional[int] = None) -> bool:
        t = now_ms() if current_ms is None else current_ms
        with self._lock:
            expiry = self._nonces.get(nonce)
            if expiry is not None and t <= expiry:
                return False
            self._nonces.pop(nonce, None)  # an expired record is replaced by a young one
            if len(self._nonces) >= self.max_nonces:
                if t > self._earliest_nonce_expiry:  # something may have expired: drop every expired ID first
                    self._nonces = OrderedDict((k, e) for k, e in self._nonces.items() if e >= t)
                    self._earliest_nonce_expiry = min(self._nonces.values(), default=math.inf)
                if len(self._nonces) >= self.max_nonces:
                    raise WireError(
                        "REPLAY_CAPACITY_EXCEEDED", "The replay window is full of unexpired envelope IDs.",
                        "Retry later with a new envelope, or raise the capacity or use a shared StateStore.",
                    )
            self._nonces[nonce] = t + ttl_ms
            self._earliest_nonce_expiry = min(self._earliest_nonce_expiry, t + ttl_ms)
            return True


class SQLiteStateStore(LedgerStore):
    """Zero-dependency crash-durable SQLite WAL StateStore (survives worker restarts)."""

    def __init__(self, db_path: str | os.PathLike[str] = "sxp_state.sqlite", *, max_nonces: int = DEFAULT_MAX_NONCES) -> None:
        if type(max_nonces) is not int or max_nonces < 1:
            raise ValueError("max_nonces must be a positive integer")
        self.max_nonces = max_nonces
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, exp_ms INTEGER)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS expiry ON kv(exp_ms)")

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            row = self._conn.execute("SELECT v, exp_ms FROM kv WHERE k = ?", (key,)).fetchone()
            if row is None:
                return None
            raw_v, exp_ms = row
            if exp_ms is not None and now_ms() > exp_ms:
                self._conn.execute("DELETE FROM kv WHERE k = ? AND exp_ms = ?", (key, exp_ms))
                return None
            return json.loads(raw_v)

    def set(self, key: str, value: Any, *, ttl_ms: Optional[int] = None) -> None:
        exp = None if ttl_ms is None else now_ms() + ttl_ms
        raw_v = json.dumps(value, separators=(",", ":"))
        with self._lock:
            self._conn.execute("DELETE FROM kv WHERE exp_ms < ?", (now_ms(),))
            self._conn.execute("INSERT OR REPLACE INTO kv (k, v, exp_ms) VALUES (?, ?, ?)", (key, raw_v, exp))

    def delete(self, key: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM kv WHERE k = ?", (key,))
            return cur.rowcount > 0

    def scan_prefix(self, prefix: str) -> List[Tuple[str, Any]]:
        """Live `(key, value)` pairs whose key starts with `prefix`, in key order. Read-only; it never deletes expired rows."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT k, v FROM kv WHERE substr(k, 1, ?) = ? AND (exp_ms IS NULL OR exp_ms >= ?) ORDER BY k",
                (len(prefix), prefix, now_ms()),
            ).fetchall()
        return [(key, json.loads(raw)) for key, raw in rows]

    def replace_if_equal(self, key: str, expected: Any, value: Any) -> bool:
        where = " WHERE k = ? AND v = ? AND (exp_ms IS NULL OR exp_ms >= ?)"
        params = (key, json.dumps(expected, separators=(",", ":")), now_ms())
        with self._lock:
            if value is None:
                return self._conn.execute("DELETE FROM kv" + where, params).rowcount == 1
            encoded = json.dumps(value, separators=(",", ":"))
            return self._conn.execute("UPDATE kv SET v = ?" + where, (encoded, *params)).rowcount == 1

    def incr_atomic(self, key: str, delta: float) -> float:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                t = now_ms()
                self._conn.execute("DELETE FROM kv WHERE exp_ms < ?", (t,))
                row = self._conn.execute("SELECT v, exp_ms FROM kv WHERE k = ?", (key,)).fetchone()
                if row is not None and row[1] is not None and t > row[1]:
                    row = None
                if row is None and delta <= 0:
                    self._conn.execute("COMMIT")
                    return 0.0
                cur = float(json.loads(row[0])) if row is not None else 0.0
                exp = row[1] if row is not None else None
                nxt = max(0.0, cur + float(delta))
                self._conn.execute("INSERT OR REPLACE INTO kv (k, v, exp_ms) VALUES (?, ?, ?)", (key, json.dumps(nxt), exp))
                self._conn.execute("COMMIT")
                return nxt
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def reserve_if_under(self, key: str, delta: float, limit: float, *, ttl_ms: Optional[int] = None) -> Tuple[bool, float]:
        if delta < 0 or not math.isfinite(delta) or not math.isfinite(limit):
            raise ValueError("Reservations require finite values and a nonnegative increment.")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                t = now_ms()
                self._conn.execute("DELETE FROM kv WHERE exp_ms < ?", (t,))
                row = self._conn.execute("SELECT v, exp_ms FROM kv WHERE k = ?", (key,)).fetchone()
                if row is not None and row[1] is not None and t > row[1]:
                    row = None
                cur = float(json.loads(row[0])) if row is not None else 0.0
                projected = cur + float(delta)
                if projected > limit:
                    self._conn.execute("ROLLBACK")
                    return False, projected
                exp = row[1] if row is not None else (None if ttl_ms is None else t + ttl_ms)
                self._conn.execute("INSERT OR REPLACE INTO kv (k, v, exp_ms) VALUES (?, ?, ?)", (key, json.dumps(projected), exp))
                self._conn.execute("COMMIT")
                return True, projected
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def check_and_mark_nonce(self, nonce: str, *, ttl_ms: int = 300_000, current_ms: Optional[int] = None) -> bool:
        t = now_ms() if current_ms is None else current_ms
        k = f"nonce:{nonce}"
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM kv WHERE exp_ms < ?", (t,))
                row = self._conn.execute("SELECT exp_ms FROM kv WHERE k = ?", (k,)).fetchone()
                if row is not None and (row[0] is None or t <= row[0]):
                    self._conn.execute("ROLLBACK")
                    return False
                if self._conn.execute("SELECT COUNT(*) FROM kv WHERE k GLOB 'nonce:*'").fetchone()[0] >= self.max_nonces:
                    raise WireError("REPLAY_CAPACITY_EXCEEDED", "The replay window is full.")
                self._conn.execute("INSERT OR REPLACE INTO kv (k, v, exp_ms) VALUES (?, '1', ?)", (k, t + ttl_ms))
                self._conn.execute("COMMIT")
                return True
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def update_document(self, key, change):
        """Atomically replace a session document and return a derived decision."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
                value, result = change(json.loads(row[0]) if row else None)
                self._conn.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", (key,json.dumps(value, allow_nan=False)))
                self._conn.execute("COMMIT")
                return result
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def verify_state_store_contract(store: StateStore, *, reopen=None, replay_capacity=None) -> None:
    """Exercise an isolated test store. Supply a reopen factory for durability checks."""
    prefix = uuid.uuid4().hex
    lease, spend, held = (kind + ":" + prefix for kind in ("lease", "grant-spend", "uncertain"))
    record = {"target": "test", "held": 2}
    store.set(lease, "pending")
    store.set(held, record)
    if not store.replace_if_equal(lease, "pending", None) or store.replace_if_equal(lease, "pending", None):
        raise AssertionError("Lease consumption must be single use")
    if store.reserve_if_under(spend, 2, 3) != (True, 2) or store.reserve_if_under(spend, 2, 3)[0]:
        raise AssertionError("Grant spend exceeded ceiling")
    if not store.check_and_mark_nonce(prefix) or store.check_and_mark_nonce(prefix):
        raise AssertionError("Replay accepted")
    if replay_capacity is not None:
        for i in range(1, replay_capacity):
            store.check_and_mark_nonce(prefix + str(i))
        try:
            store.check_and_mark_nonce(prefix + "-overflow")
        except WireError as exc:
            if exc.code != "REPLAY_CAPACITY_EXCEEDED":
                raise
        else:
            raise AssertionError("Replay capacity failed open")
    view = reopen() if reopen else store
    try:
        if view.get(held) != record or view.get(spend) != 2 or view.get(lease) is not None or view.check_and_mark_nonce(prefix):
            raise AssertionError("Committed ledger state lost")
    finally:
        if reopen and hasattr(view, "close"):
            view.close()
