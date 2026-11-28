"""Core data structures for the 7-field SXP Core Envelope (v0.5)."""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Optional
from .canonical import content_hash


def now_ms() -> int:
    return int(time.time() * 1000)


class TaintLevel(str, Enum):
    INSTRUCTION = "instruction"
    TRUSTED_DATA = "trusted_data"
    UNTRUSTED_DATA = "untrusted_data"


class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"

    @property
    def rank(self) -> int:
        return _CLASSIFICATION_RANK[self]


_CLASSIFICATION_RANK: Dict[DataClassification, int] = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
}


class EffectClass(str, Enum):
    READ = "read"
    IDEMPOTENT = "idempotent"
    SOFT_HOLD = "soft_hold"
    BEST_EFFORT_UNDO = "best_effort_undo"
    UNVERIFIED_WRITE = "unverified_write"
    IRREVERSIBLE = "irreversible"

    @property
    def rank(self) -> int:
        return _EFFECT_RANK[self]

    @property
    def is_mutating(self) -> bool:
        return self.rank > _EFFECT_RANK[EffectClass.READ]


_EFFECT_RANK: Dict[EffectClass, int] = {
    EffectClass.READ: 0,
    EffectClass.IDEMPOTENT: 1,
    EffectClass.SOFT_HOLD: 2,
    EffectClass.BEST_EFFORT_UNDO: 3,
    EffectClass.UNVERIFIED_WRITE: 4,
    EffectClass.IRREVERSIBLE: 5,
}


class SXPError(Exception):
    def __init__(self, code: str, message: str, recovery_hint: Optional[str] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.recovery_hint = recovery_hint

    def to_diagnostic(self) -> str:
        if self.recovery_hint:
            return f"Blocked ({self.code}): {self.message} {self.recovery_hint}"
        return f"Blocked ({self.code}): {self.message}"


class WireError(SXPError, ValueError):
    """A wire frame was malformed, oversized, unauthenticated, stale or replayed.

    Carries a portable `code` (`INVALID_FRAME`, `FRAME_TOO_LARGE`, `INVALID_ENVELOPE_SIGNATURE`,
    `REPLAY_DETECTED`, `STALE_ENVELOPE`). It is also a `ValueError` so 1.0 and 1.1 callers keep working.
    """


class NotCommittedError(SXPError):
    """Raise from a tool handler only when it can PROVE nothing was committed (it refused before any remote effect).

    It is the one failure that lets the kernel refund the call's spend reservation. Anything else a handler raises
    (a timeout, a broken connection, an unexpected exception) does not prove the effect did not happen, so the
    reservation stays counted against the cap as `uncertain` until the host reconciles it.
    """

    def __init__(self, message: str = "The call was rejected before anything was committed.", recovery_hint: Optional[str] = None):
        super().__init__("NOT_COMMITTED", message, recovery_hint)


class OutcomeUncertainError(SXPError):
    """A call with spend at stake failed in a way that does not prove the effect did not happen.

    The reservation stays counted against the cap. `receipt` identifies it: once the host has checked the external
    system, `AgentKernel.reconcile_spend(receipt, committed=...)` confirms the charge or releases it.
    """

    def __init__(self, message: str, recovery_hint: Optional[str] = None, *, receipt: Optional[str] = None):
        super().__init__("OUTCOME_UNCERTAIN", message, recovery_hint)
        self.receipt = receipt


class CapabilityEscalationError(SXPError):
    def __init__(self, message: str, recovery_hint: Optional[str] = None):
        super().__init__("CAPABILITY_ESCALATION", message, recovery_hint)


_MAX_SCOPES = 32
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]+")


def _clean_scopes(scopes: Iterable[Any]) -> tuple[str, ...]:
    """Bound and flatten scope names; they come from hosts and upstream servers, not from the model."""
    return tuple(sorted({_CONTROL_RE.sub(" ", str(s)).strip()[:256] for s in list(scopes)[:_MAX_SCOPES]} - {""}))


class _ScopeError(CapabilityEscalationError):
    """A credential problem a host can fix by obtaining consent, with the scopes it must ask for."""
    _code = "AUTH_REQUIRED"

    def __init__(self, message: str, required_scopes: Iterable[Any] = (), *, target: Optional[str] = None, recovery_hint: Optional[str] = None):
        super().__init__(message, recovery_hint or "Ask the user to consent to the listed scopes, then retry the call.")
        self.code = self._code
        self.required_scopes = _clean_scopes(required_scopes)
        self.target = None if target is None else _CONTROL_RE.sub(" ", str(target))[:256]

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "required_scopes": list(self.required_scopes), "target": self.target}

    def scrubbed(self, scrub: Callable[[Any], Any]) -> "_ScopeError":
        return type(self)(scrub(self.message), [scrub(s) for s in self.required_scopes], target=scrub(self.target), recovery_hint=scrub(self.recovery_hint))


class AuthRequiredError(_ScopeError):
    """No usable credential for the target. The host should run its own consent flow, then retry."""
    _code = "AUTH_REQUIRED"


class InsufficientScopeError(_ScopeError):
    """A credential exists but lacks scopes. The host should request incremental consent, then retry."""
    _code = "INSUFFICIENT_SCOPE"


class PrivacyViolationError(SXPError):
    def __init__(self, message: str, recovery_hint: Optional[str] = None):
        super().__init__(
            "PRIVACY_VIOLATION",
            message,
            recovery_hint or "Use Reducer.redact() or Reducer.attest() before crossing this boundary.",
        )


class HardRailViolationError(SXPError):
    def __init__(self, rail_id: str, message: str, recovery_hint: Optional[str] = None):
        self.rail_id = rail_id
        super().__init__(f"HARD_RAIL:{rail_id}", message, recovery_hint)


class BudgetExhaustedError(SXPError):
    def __init__(self, resource: str, teardown_available: bool = True):
        hint = (
            "Enter teardown mode: emit best-so-far result and run cleanup rollbacks."
            if teardown_available
            else "Teardown reserve also exhausted; halting immediately."
        )
        super().__init__("BUDGET_EXHAUSTED", f"Resource '{resource}' exhausted.", hint)
        self.resource = resource
        self.teardown_available = teardown_available


class StateDriftError(SXPError):
    def __init__(self, message: str = "Underlying state changed since preview."):
        super().__init__(
            "STATE_DRIFT",
            message,
            "Re-run the action with preview=true to inspect updated terms and get a fresh confirm_token.",
        )


@dataclass(frozen=True, slots=True)
class ProvenanceRoot:
    hash: str
    origin: str
    substrate: str = "unknown"
    weight: float = 1.0
    verified: bool = False
    signature: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hash": self.hash,
            "origin": self.origin,
            "substrate": self.substrate,
            "weight": round(float(self.weight), 6),
            "verified": bool(self.verified),
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProvenanceRoot":
        return cls(
            hash=data["hash"],
            origin=data["origin"],
            substrate=data.get("substrate", "unknown"),
            weight=float(data.get("weight", 1.0)),
            verified=bool(data.get("verified", False)),
            signature=data.get("signature"),
        )


@dataclass(slots=True)
class Provenance:
    roots: List[ProvenanceRoot] = field(default_factory=list)
    substrate: str = "unknown"

    def to_dict(self) -> Dict[str, Any]:
        return {"roots": [r.to_dict() for r in self.roots[:4]], "substrate": self.substrate}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Provenance":
        return cls(
            roots=[ProvenanceRoot.from_dict(r) for r in data.get("roots", [])[:4]],
            substrate=data.get("substrate", "unknown"),
        )


@dataclass(slots=True)
class ProfileDescriptor:
    active: str = "sxp:core/0.1"
    supported: List[str] = field(default_factory=lambda: ["sxp:core/0.1"])

    def to_dict(self) -> Dict[str, Any]:
        return {"active": self.active, "supported": list(self.supported)}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProfileDescriptor":
        return cls(
            active=data.get("active", "sxp:core/0.1"),
            supported=list(data.get("supported", ["sxp:core/0.1"])),
        )


@dataclass(slots=True)
class CoreEnvelope:
    causal_parent: Optional[str]
    capability: Dict[str, Any]
    budget: Dict[str, Any]
    effect: EffectClass
    payload: Dict[str, Any]
    rails: List[Dict[str, Any]] = field(default_factory=list)
    provenance: Optional[Provenance] = None
    profile: ProfileDescriptor = field(default_factory=ProfileDescriptor)
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = self.compute_id()

    def body_dict(self) -> Dict[str, Any]:
        return {
            "causal_parent": self.causal_parent,
            "capability": self.capability,
            "budget": self.budget,
            "effect": self.effect.value if isinstance(self.effect, EffectClass) else self.effect,
            "rails": self.rails,
            "provenance": self.provenance.to_dict() if self.provenance else None,
            "profile": self.profile.to_dict(),
            "payload": self.payload,
        }

    def compute_id(self) -> str:
        return content_hash(self.body_dict())

    def to_dict(self) -> Dict[str, Any]:
        d = self.body_dict()
        d["id"] = self.id
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CoreEnvelope":
        prov = Provenance.from_dict(data["provenance"]) if data.get("provenance") else None
        prof = ProfileDescriptor.from_dict(data.get("profile", {}))
        return cls(
            id=data.get("id", ""),
            causal_parent=data.get("causal_parent"),
            capability=data["capability"],
            budget=data["budget"],
            effect=EffectClass(data["effect"]),
            rails=data.get("rails", []),
            provenance=prov,
            profile=prof,
            payload=data["payload"],
        )


@dataclass(frozen=True, slots=True)
class WrappedResult:
    """Unforgeable internal wrapper returned by SXP bridges (cannot be spoofed via raw JSON dicts)."""

    data: Any
    provenance: Provenance
