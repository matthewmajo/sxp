"""Multi-unit Propagating Resource Envelopes with untouchable 10% teardown reserve."""
from __future__ import annotations
from dataclasses import dataclass, field
import threading
from typing import Any, Dict, Optional
from .types import BudgetExhaustedError, now_ms


@dataclass(slots=True)
class Budget:
    wall_ms: Optional[int] = None
    tokens: Optional[int] = None
    cost_micros: Optional[int] = None
    depth: Optional[int] = None
    reserve_ratio: float = 0.10

    def to_dict(self) -> Dict[str, Any]:
        return {
            "wall_ms": self.wall_ms,
            "tokens": self.tokens,
            "cost_micros": self.cost_micros,
            "depth": self.depth,
            "reserve_ratio": self.reserve_ratio,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Budget":
        return cls(
            wall_ms=data.get("wall_ms"),
            tokens=data.get("tokens"),
            cost_micros=data.get("cost_micros"),
            depth=data.get("depth"),
            reserve_ratio=float(data.get("reserve_ratio", 0.10)),
        )


@dataclass
class BudgetAccount:
    limit: Budget
    started_at_ms: int = field(default_factory=now_ms)
    used_tokens: int = 0
    used_cost_micros: int = 0
    used_depth: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _soft_cap(self, total: Optional[int]) -> Optional[int]:
        return None if total is None else int(total * (1.0 - self.limit.reserve_ratio))

    def remaining(self, current_ms: Optional[int] = None, *, teardown: bool = False) -> Dict[str, Optional[int]]:
        t = now_ms() if current_ms is None else current_ms
        elapsed = max(0, t - self.started_at_ms)
        wall_cap = self.limit.wall_ms if teardown else self._soft_cap(self.limit.wall_ms)
        tok_cap = self.limit.tokens if teardown else self._soft_cap(self.limit.tokens)
        cost_cap = self.limit.cost_micros if teardown else self._soft_cap(self.limit.cost_micros)
        return {
            "wall_ms": None if wall_cap is None else max(0, wall_cap - elapsed),
            "tokens": None if tok_cap is None else max(0, tok_cap - self.used_tokens),
            "cost_micros": None if cost_cap is None else max(0, cost_cap - self.used_cost_micros),
            "depth": None if self.limit.depth is None else max(0, self.limit.depth - self.used_depth),
        }

    def check_and_consume(
        self,
        *,
        tokens: int = 0,
        cost_micros: int = 0,
        depth_delta: int = 0,
        teardown: bool = False,
        current_ms: Optional[int] = None,
    ) -> None:
        if tokens < 0 or cost_micros < 0 or depth_delta < 0:
            raise ValueError("Budget consumption deltas must be non-negative.")
        with self._lock:
            t = now_ms() if current_ms is None else current_ms
            elapsed = max(0, t - self.started_at_ms)
            self._check_one("wall_ms", self.limit.wall_ms, elapsed, teardown)
            self._check_one("tokens", self.limit.tokens, self.used_tokens + tokens, teardown)
            self._check_one("cost_micros", self.limit.cost_micros, self.used_cost_micros + cost_micros, teardown)
            if self.limit.depth is not None and (self.used_depth + depth_delta) > self.limit.depth:
                raise BudgetExhaustedError("depth", teardown_available=not teardown)
            self.used_tokens += tokens
            self.used_cost_micros += cost_micros
            self.used_depth += depth_delta

    def _check_one(self, name: str, total: Optional[int], projected: int, teardown: bool) -> None:
        if total is None:
            return
        soft = self._soft_cap(total)
        assert soft is not None
        if not teardown and projected > soft:
            raise BudgetExhaustedError(name, teardown_available=True)
        if teardown and projected > total:
            raise BudgetExhaustedError(name, teardown_available=False)

    def lease_tranche(self, *, fraction: float = 0.25, current_ms: Optional[int] = None) -> "BudgetAccount":
        if not (0.0 < fraction <= 1.0):
            raise ValueError("fraction must be in (0, 1].")
        rem = self.remaining(current_ms=current_ms, teardown=False)
        child_limit = Budget(
            wall_ms=None if rem["wall_ms"] is None else max(1, int(rem["wall_ms"] * fraction)),
            tokens=None if rem["tokens"] is None else max(1, int(rem["tokens"] * fraction)),
            cost_micros=None if rem["cost_micros"] is None else max(1, int(rem["cost_micros"] * fraction)),
            depth=None if rem["depth"] is None else max(0, rem["depth"] - 1),
            reserve_ratio=self.limit.reserve_ratio,
        )
        return BudgetAccount(limit=child_limit, started_at_ms=now_ms() if current_ms is None else current_ms)

    def format_telemetry(self, current_ms: Optional[int] = None) -> str:
        rem = self.remaining(current_ms=current_ms, teardown=False)
        parts = []
        if rem["wall_ms"] is not None:
            parts.append(f"{rem['wall_ms'] / 1000:.1f}s left")
        if rem["tokens"] is not None:
            parts.append(f"{rem['tokens']} tok left")
        if rem["cost_micros"] is not None:
            parts.append(f"${rem['cost_micros'] / 1_000_000:.3f} left")
        if rem["depth"] is not None:
            parts.append(f"{rem['depth']} hops left")
        return " | ".join(parts) if parts else "unbounded"
