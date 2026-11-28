"""Capability tokens (monotonic attenuation & taint shedding), edge-only CredentialVault,
and immutable Hard Rails."""
from __future__ import annotations
from dataclasses import dataclass, field
import hashlib
import hmac
import math
import re
import secrets
import unicodedata
import urllib.parse
from copy import deepcopy
import inspect as py_inspect
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from .canonical import canonical_bytes
from .privacy import DEFAULT_CLEARANCE, Clearance, _intersect_grants
from .types import (
    AuthRequiredError,
    CapabilityEscalationError,
    InsufficientScopeError,
    EffectClass,
    HardRailViolationError,
    SXPError,
    TaintLevel,
    now_ms,
)

_TAINT_RANK = {
    TaintLevel.INSTRUCTION: 0,
    TaintLevel.TRUSTED_DATA: 1,
    TaintLevel.UNTRUSTED_DATA: 2,
}


@dataclass(slots=True)
class Capability:
    allowed_actions: Set[str] = field(default_factory=lambda: {"*"})
    allowed_scopes: Set[str] = field(default_factory=lambda: {"*"})
    max_effect: EffectClass = EffectClass.READ
    taint: TaintLevel = TaintLevel.INSTRUCTION
    expires_at_ms: Optional[int] = None
    issuer: str = "local"
    subject: str = "agent"
    token_id: str = field(default_factory=lambda: f"cap_{secrets.token_hex(8)}")
    credential_ref: Optional[str] = None
    credential_scopes: Set[str] = field(default_factory=set)
    clearance: Clearance = field(default_factory=Clearance)
    signature: Optional[str] = None

    def canonical_payload(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "token_id": self.token_id,
            "issuer": self.issuer,
            "subject": self.subject,
            "taint": self.taint.value,
            "allowed_actions": sorted(self.allowed_actions),
            "allowed_scopes": sorted(self.allowed_scopes),
            "max_effect": self.max_effect.value,
            "expires_at_ms": self.expires_at_ms,
        }
        if self.credential_ref is not None or self.credential_scopes:
            payload["credential_ref"] = self.credential_ref
            payload["credential_scopes"] = sorted(self.credential_scopes)
        if self.clearance != DEFAULT_CLEARANCE:
            payload["clearance"] = self.clearance.to_dict()
        return payload

    def sign(self, secret: bytes) -> str:
        sig = hmac.new(secret, canonical_bytes(self.canonical_payload()), hashlib.sha256).hexdigest()
        self.signature = f"hmac-sha256:{sig}"
        return self.signature

    def verify(
        self,
        secret: Optional[bytes] = None,
        *,
        verifier: Optional[Callable[[bytes, str], bool]] = None,
    ) -> bool:
        if not self.signature:
            return False
        payload_bytes = canonical_bytes(self.canonical_payload())
        if verifier is not None:
            return bool(verifier(payload_bytes, self.signature))
        if secret is None or not self.signature.startswith("hmac-sha256:"):
            return False
        expected = hmac.new(secret, payload_bytes, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, self.signature.split(":", 1)[1])

    def attenuate(
        self,
        *,
        allowed_actions: Optional[Iterable[str]] = None,
        allowed_scopes: Optional[Iterable[str]] = None,
        max_effect: Optional[EffectClass] = None,
        taint: Optional[TaintLevel] = None,
        expires_at_ms: Optional[int] = ...,  # type: ignore[assignment]
        subject: Optional[str] = None,
        credential_ref: Optional[str] = ...,  # type: ignore[assignment]
        credential_scopes: Optional[Iterable[str]] = None,
        clearance: Optional[Clearance] = None,
        signing_secret: Optional[bytes] = None,
    ) -> "Capability":
        new_actions = set(self.allowed_actions) if allowed_actions is None else set(allowed_actions)
        if "*" not in self.allowed_actions and ("*" in new_actions or not new_actions.issubset(self.allowed_actions)):
            raise CapabilityEscalationError(
                f"Cannot widen allowed_actions from {sorted(self.allowed_actions)} to {sorted(new_actions)}."
            )

        new_scopes = set(self.allowed_scopes) if allowed_scopes is None else set(allowed_scopes)
        if "*" not in self.allowed_scopes and ("*" in new_scopes or not new_scopes.issubset(self.allowed_scopes)):
            raise CapabilityEscalationError(
                f"Cannot widen allowed_scopes from {sorted(self.allowed_scopes)} to {sorted(new_scopes)}."
            )

        new_effect = self.max_effect if max_effect is None else max_effect
        if new_effect.rank > self.max_effect.rank:
            raise CapabilityEscalationError(f"Cannot escalate max_effect from {self.max_effect.value} to {new_effect.value}.")

        new_taint = self.taint if taint is None else taint
        if _TAINT_RANK[new_taint] < _TAINT_RANK[self.taint]:
            raise CapabilityEscalationError(
                f"Cannot downgrade taint from {self.taint.value} to {new_taint.value}.",
                "Use Reducer.extract() on a quarantined branch instead.",
            )

        new_exp = self.expires_at_ms if expires_at_ms is ... else expires_at_ms
        if self.expires_at_ms is not None and (new_exp is None or new_exp > self.expires_at_ms):
            raise CapabilityEscalationError("Cannot extend capability expiry past parent deadline.")

        new_cred_ref = self.credential_ref if credential_ref is ... else credential_ref
        if new_cred_ref is not None and (self.credential_ref is None or new_cred_ref != self.credential_ref):
            raise CapabilityEscalationError("Cannot forge or swap credential_ref; only identical pass-through or dropping (None) is allowed.")

        if new_cred_ref is None:
            new_cred_scopes: Set[str] = set()
        else:
            new_cred_scopes = set(self.credential_scopes) if credential_scopes is None else set(credential_scopes)
            if "*" not in self.credential_scopes and ("*" in new_cred_scopes or not new_cred_scopes.issubset(self.credential_scopes)):
                raise CapabilityEscalationError(
                    f"Cannot widen credential_scopes from {sorted(self.credential_scopes)} to {sorted(new_cred_scopes)}."
                )

        if new_taint == TaintLevel.UNTRUSTED_DATA:
            new_cred_ref = None
            new_cred_scopes = set()

        new_clearance = (
            self.clearance
            if clearance is None
            else self.clearance.attenuate(
                max_classification=clearance.max_classification,
                allowed_residencies=clearance.allowed_residencies,
                allowed_purposes=clearance.allowed_purposes,
            )
        )

        child = Capability(
            allowed_actions=new_actions,
            allowed_scopes=new_scopes,
            max_effect=new_effect,
            taint=new_taint,
            expires_at_ms=new_exp,
            issuer=self.subject,
            subject=subject or f"{self.subject}:child",
            credential_ref=new_cred_ref,
            credential_scopes=new_cred_scopes,
            clearance=new_clearance,
        )
        if signing_secret is not None:
            child.sign(signing_secret)
        return child

    def shed_for_taint(self) -> "Capability":
        return Capability(
            allowed_actions=set(self.allowed_actions),
            allowed_scopes=set(self.allowed_scopes),
            max_effect=EffectClass.READ,
            taint=TaintLevel.UNTRUSTED_DATA,
            expires_at_ms=self.expires_at_ms,
            issuer=self.issuer,
            subject=self.subject,
            credential_ref=None,
            credential_scopes=set(),
            clearance=self.clearance,
        )

    def intersect(self, other: "Capability", *, clearance: Clearance) -> "Capability":
        deadlines = [t for t in (self.expires_at_ms, other.expires_at_ms) if t is not None]
        credential_ref = self.credential_ref if self.credential_ref == other.credential_ref else None
        return self.attenuate(
            allowed_actions=_intersect_grants(self.allowed_actions, other.allowed_actions),
            allowed_scopes=_intersect_grants(self.allowed_scopes, other.allowed_scopes),
            max_effect=min(self.max_effect, other.max_effect, key=lambda effect: effect.rank),
            taint=max(self.taint, other.taint, key=_TAINT_RANK.__getitem__),
            expires_at_ms=min(deadlines) if deadlines else None,
            subject=self.subject,
            credential_ref=credential_ref,
            credential_scopes=_intersect_grants(self.credential_scopes, other.credential_scopes),
            clearance=self.clearance.intersect(other.clearance).intersect(clearance),
        )

    def permits(self, action: str, effect: EffectClass, scope: Optional[str] = None, current_ms: Optional[int] = None) -> None:
        if self.expires_at_ms is not None and (now_ms() if current_ms is None else current_ms) > self.expires_at_ms:
            raise CapabilityEscalationError("Capability token has expired.", "Request a renewed capability.")
        if "*" not in self.allowed_actions and action not in self.allowed_actions:
            raise CapabilityEscalationError(f"Action '{action}' is not in allowed_actions {sorted(self.allowed_actions)}.")
        if "*" not in self.allowed_scopes and scope not in self.allowed_scopes:
            raise CapabilityEscalationError(f"Scope '{scope}' is not in allowed_scopes {sorted(self.allowed_scopes)}.")
        if effect.rank > self.max_effect.rank:
            raise CapabilityEscalationError(
                f"Effect '{effect.value}' exceeds max_effect '{self.max_effect.value}'.",
                "Use preview=true or escalate to an untainted branch.",
            )

    def to_dict(self) -> Dict[str, Any]:
        return {**self.canonical_payload(), "signature": self.signature}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Capability":
        def strings(value: Any) -> Set[str]:
            if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
                raise ValueError("Capability grant lists must contain strings.")
            return set(value)

        if not isinstance(data, dict) or any(not isinstance(data.get(key), str) or not data[key] for key in ("token_id", "issuer", "subject")):
            raise ValueError("Capability requires token_id, issuer and subject.")
        expiry = data.get("expires_at_ms")
        if expiry is not None and (type(expiry) is not int or not 0 <= expiry <= 2**53 - 1):
            raise ValueError("Invalid capability expiry.")
        clearance = data.get("clearance", DEFAULT_CLEARANCE.to_dict())
        if not isinstance(clearance, dict):
            raise ValueError("Invalid capability clearance.")
        strings(clearance["allowed_residencies"])
        strings(clearance["allowed_purposes"])
        if not isinstance(clearance.get("max_classification"), str):
            raise ValueError("Invalid capability classification.")
        if data.get("credential_ref") is not None and not isinstance(data["credential_ref"], str):
            raise ValueError("Invalid capability credential reference.")
        return cls(
            token_id=data["token_id"],
            issuer=data["issuer"],
            subject=data["subject"],
            taint=TaintLevel(data["taint"]),
            allowed_actions=strings(data["allowed_actions"]),
            allowed_scopes=strings(data["allowed_scopes"]),
            max_effect=EffectClass(data["max_effect"]),
            expires_at_ms=expiry,
            credential_ref=data.get("credential_ref"),
            credential_scopes=strings(data.get("credential_scopes", [])),
            clearance=Clearance.from_dict(clearance),
            signature=data.get("signature"),
        )


@dataclass(slots=True)
class _VaultEntry:
    credential_ref: str
    app_id: str
    secret_payload: Any
    granted_scopes: Set[str]
    expires_at_ms: Optional[int] = None
    refresher: Optional[Callable[[], Any]] = None
    revoked: bool = False


class CredentialVault:
    """Edge-only credential store. Raw OAuth tokens / API keys never enter HandleStore,
    CoreEnvelope, CausalDAG, or model contexts."""

    def __init__(self, *, token_provider: Optional[Callable[[str, str, Tuple[str, ...]], Any]] = None) -> None:
        """`token_provider(subject, target, scopes)` lets the host fetch or refresh a token at call time.

        It only supplies token material. It is consulted after the taint and capability-scope gates,
        so it cannot widen what a capability allows. It may be sync or async (async needs `acall`).
        """
        self._entries: Dict[str, _VaultEntry] = {}
        self.token_provider = token_provider

    def register(
        self,
        credential_ref: str,
        *,
        app_id: str,
        secret_payload: Any,
        granted_scopes: Iterable[str],
        expires_at_ms: Optional[int] = None,
        refresher: Optional[Callable[[], Any]] = None,
    ) -> str:
        self._entries[credential_ref] = _VaultEntry(
            credential_ref=credential_ref,
            app_id=app_id,
            secret_payload=secret_payload,
            granted_scopes=set(granted_scopes),
            expires_at_ms=expires_at_ms,
            refresher=refresher,
        )
        return credential_ref

    def revoke(self, credential_ref: str) -> bool:
        entry = self._entries.get(credential_ref)
        if entry is None:
            return False
        entry.revoked = True
        return True

    def resolve_for_transport(
        self,
        cap: Capability,
        *,
        app_id: str,
        required_scopes: Iterable[str],
        current_ms: Optional[int] = None,
    ) -> Any:
        req_set = set(required_scopes)
        if cap.taint == TaintLevel.UNTRUSTED_DATA:
            raise CapabilityEscalationError(
                f"Tainted branch cannot resolve credentials for app '{app_id}'.",
                "Run Reducer.extract() on untrusted data before calling authenticated apps.",
            )
        if not cap.credential_ref:
            raise CapabilityEscalationError(
                f"No credential_ref bound on capability for app '{app_id}'.",
                "Request user OAuth consent via ElicitationNeeded(kind='consent').",
            )
        entry = self._entries.get(cap.credential_ref)
        if entry is None or entry.revoked:
            raise CapabilityEscalationError(f"Credential '{cap.credential_ref}' is missing or revoked.")
        if entry.app_id != app_id and entry.app_id != "*":
            raise CapabilityEscalationError(f"Credential '{cap.credential_ref}' is bound to '{entry.app_id}', not '{app_id}'.")
        if "*" not in cap.credential_scopes and not req_set.issubset(cap.credential_scopes):
            raise CapabilityEscalationError(
                f"Capability credential_scopes {sorted(cap.credential_scopes)} missing {sorted(req_set - cap.credential_scopes)}."
            )
        if "*" not in entry.granted_scopes and not req_set.issubset(entry.granted_scopes):
            raise CapabilityEscalationError(
                f"Vault credential lacks required scopes {sorted(req_set - entry.granted_scopes)}."
            )
        t = now_ms() if current_ms is None else current_ms
        if entry.expires_at_ms is not None and t > entry.expires_at_ms:
            if entry.refresher is not None:
                refreshed = entry.refresher()
                if isinstance(refreshed, tuple) and len(refreshed) == 2:
                    entry.secret_payload, entry.expires_at_ms = refreshed
                else:
                    entry.secret_payload, entry.expires_at_ms = refreshed, None
            if entry.refresher is None or (entry.expires_at_ms is not None and t > entry.expires_at_ms):
                raise CapabilityEscalationError(f"Credential '{cap.credential_ref}' has expired.")
        return entry.secret_payload

    def _provider_scopes(self, cap: Capability, app_id: str, required_scopes: Iterable[str]) -> Tuple[str, ...]:
        req = tuple(sorted(set(required_scopes)))
        if cap.taint == TaintLevel.UNTRUSTED_DATA:
            raise CapabilityEscalationError(
                f"Tainted branch cannot resolve credentials for app '{app_id}'.",
                "Run Reducer.extract() on untrusted data before calling authenticated apps.",
            )
        if not cap.credential_ref:  # same binding rule as the static path; attenuation drops scopes without it
            raise CapabilityEscalationError(
                f"No credential_ref bound on capability for app '{app_id}'.",
                "Bind a credential_ref (any label) on the capability; the token_provider supplies the token itself.",
            )
        if "*" not in cap.credential_scopes and not set(req).issubset(cap.credential_scopes):
            raise CapabilityEscalationError(
                f"Capability credential_scopes {sorted(cap.credential_scopes)} missing {sorted(set(req) - cap.credential_scopes)}."
            )
        return req

    @staticmethod
    def _accept_token(token: Any, scopes: Tuple[str, ...], target: str) -> Any:
        if token is None or token == "" or token == {}:
            raise AuthRequiredError(f"No credential is available for '{target}'.", scopes, target=target)
        return token

    @staticmethod
    def _provider_failed(exc: Exception, scopes: Tuple[str, ...], target: str) -> Exception:
        # Provider messages can embed the token it just handled, so keep only the typed scope metadata.
        if isinstance(exc, InsufficientScopeError):
            return InsufficientScopeError(f"The credential for '{target}' lacks required scopes.", exc.required_scopes or scopes, target=target)
        return AuthRequiredError(f"No credential is available for '{target}'.", getattr(exc, "required_scopes", None) or scopes, target=target)

    def resolve_for_call(self, cap: Capability, *, app_id: str, required_scopes: Iterable[str], target: str, current_ms: Optional[int] = None) -> Any:
        """Resolve a credential for one call. Uses the host's `token_provider` when one is set."""
        if self.token_provider is None:
            return self.resolve_for_transport(cap, app_id=app_id, required_scopes=required_scopes, current_ms=current_ms)
        scopes = self._provider_scopes(cap, app_id, required_scopes)
        try:
            token = self.token_provider(cap.subject, target, scopes)
        except Exception as exc:
            raise self._provider_failed(exc, scopes, target) from None
        if py_inspect.isawaitable(token):
            if py_inspect.iscoroutine(token):
                token.close()
            raise TypeError("An async token_provider requires acall().")
        return self._accept_token(token, scopes, target)

    async def aresolve_for_call(self, cap: Capability, *, app_id: str, required_scopes: Iterable[str], target: str, current_ms: Optional[int] = None) -> Any:
        if self.token_provider is None:
            return self.resolve_for_transport(cap, app_id=app_id, required_scopes=required_scopes, current_ms=current_ms)
        scopes = self._provider_scopes(cap, app_id, required_scopes)
        try:
            token = self.token_provider(cap.subject, target, scopes)
            if py_inspect.isawaitable(token):
                token = await token
        except Exception as exc:
            raise self._provider_failed(exc, scopes, target) from None
        return self._accept_token(token, scopes, target)

    @staticmethod
    def _extract_secret_strings(payload: Any) -> List[str]:
        if isinstance(payload, str):
            return [payload] if payload else []
        if isinstance(payload, dict):
            out: List[str] = []
            for v in payload.values():
                out.extend(CredentialVault._extract_secret_strings(v))
            return out
        if isinstance(payload, (list, tuple)):
            out = []
            for v in payload:
                out.extend(CredentialVault._extract_secret_strings(v))
            return out
        return []

    def scrub_secrets(self, value: Any, secret_payload: Any = None, *, secrets_list: Optional[List[str]] = None) -> Any:
        """Scrub ONLY the specific credential resolved for this call (no cross-app secret oracle!)."""
        slist = secrets_list if secrets_list is not None else self._extract_secret_strings(secret_payload)
        if not slist:
            return value
        if isinstance(value, str):
            out = value
            for s in sorted(set(slist), key=len, reverse=True):
                if s in out:
                    out = out.replace(s, "[REDACTED_SECRET]")
            return out
        if isinstance(value, (list, tuple)):
            return [self.scrub_secrets(v, secrets_list=slist) for v in value]
        if isinstance(value, dict):
            return {self.scrub_secrets(k, secrets_list=slist): self.scrub_secrets(v, secrets_list=slist) for k, v in value.items()}
        return value


_NUM_STR_CLEAN_RE = re.compile(r"[,$\s£€_]")
_CTRL_AND_ZERO_WIDTH_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\ufeff]")


def _extract_numeric_field_values(obj: Any, field_name: str, _depth: int = 0) -> List[Any]:
    """Recursively find all values for `field_name` across nested dicts/lists (bounded depth)."""
    if _depth > 12:
        raise SXPError("ARGUMENT_DEPTH_EXCEEDED", "Numeric rail arguments exceed the maximum nesting depth.")
    target_norm = unicodedata.normalize("NFKC", field_name).lower()
    found: List[Any] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if unicodedata.normalize("NFKC", str(k)).lower() == target_norm:
                found.append(v)
            if isinstance(v, (dict, list, tuple)):
                found.extend(_extract_numeric_field_values(v, field_name, _depth + 1))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if isinstance(item, (dict, list, tuple)):
                found.extend(_extract_numeric_field_values(item, field_name, _depth + 1))
    return found


def _coerce_strict_float(raw: Any, field_name: str, rail_id: str) -> float:
    if isinstance(raw, bool):
        raise HardRailViolationError(rail_id, f"Boolean value {raw!r} rejected for numeric field '{field_name}'.")
    if isinstance(raw, (int, float)):
        val = float(raw)
    elif isinstance(raw, str):
        cleaned = _NUM_STR_CLEAN_RE.sub("", unicodedata.normalize("NFKC", raw).strip())
        try:
            val = float(cleaned)
        except ValueError as exc:
            raise HardRailViolationError(rail_id, f"Non-numeric string {raw!r} rejected for '{field_name}'.") from exc
    else:
        raise HardRailViolationError(rail_id, f"Unsupported type {type(raw).__name__} for numeric field '{field_name}'.")
    if not math.isfinite(val):
        raise HardRailViolationError(rail_id, f"Non-finite value {raw!r} rejected for numeric field '{field_name}'.")
    return val


_DOMAIN_TOKEN_RE = re.compile(r"[\w\u0300-\u036f-]+(?:\.[\w\u0300-\u036f-]+)*")
_DOMAIN_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


def _normalize_domain_name(name: str) -> str:
    name = unicodedata.normalize("NFKC", name).translate(_DOMAIN_DOTS).lower().strip(".")
    if not name.isascii():
        try:
            return name.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return name


def _canonicalize_for_domain_check(obj: Any) -> str:
    if isinstance(obj, str):
        s = obj
        for _ in range(3):
            unq = urllib.parse.unquote(s)
            if unq == s:
                break
            s = unq
        return _CTRL_AND_ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", s)).translate(_DOMAIN_DOTS).lower()
    if isinstance(obj, dict):
        return " ".join(_canonicalize_for_domain_check(k) + " " + _canonicalize_for_domain_check(v) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return " ".join(_canonicalize_for_domain_check(v) for v in obj)
    return ""


@dataclass(slots=True)
class HardRail:
    id: str
    kind: str  # "max_numeric_arg" | "require_preview" | "require_human_approval" | "block_tainted_egress" | "deny_domains" | "custom"
    description: str
    params: Dict[str, Any] = field(default_factory=dict)
    signature: Optional[str] = None
    validator: Optional[Callable[[str, Dict[str, Any], EffectClass], Optional[str]]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "description": self.description, "params": self.params, "signature": self.signature}

    def sign(self, secret: bytes) -> str:
        body = {"id": self.id, "kind": self.kind, "description": self.description, "params": self.params}
        sig = hmac.new(secret, canonical_bytes(body), hashlib.sha256).hexdigest()
        self.signature = f"hmac-sha256:{sig}"
        return self.signature

    def verify(self, secret: bytes) -> bool:
        if not self.signature or not self.signature.startswith("hmac-sha256:"):
            return False
        body = {"id": self.id, "kind": self.kind, "description": self.description, "params": self.params}
        expected = hmac.new(secret, canonical_bytes(body), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, self.signature.split(":", 1)[1])

    @classmethod
    def max_spend(
        cls,
        limit: float,
        field_name: str = "amount",
        *,
        cumulative: bool = True,
        allow_negative: bool = False,
        min_effect: EffectClass = EffectClass.IDEMPOTENT,
        window_ms: Optional[int] = None,
    ) -> "HardRail":
        if not math.isfinite(limit) or limit < 0 or (window_ms is not None and (type(window_ms) is not int or window_ms <= 0)):
            raise ValueError("Expected a finite nonnegative limit and a positive window.")
        params: Dict[str, Any] = {
            "field": field_name,
            "max": float(limit),
            "cumulative": bool(cumulative),
            "allow_negative": bool(allow_negative),
            "min_effect_rank": min_effect.rank,
        }
        if window_ms is not None:
            params["window_ms"] = int(window_ms)
        return cls(
            id=f"max_{field_name}_{limit}",
            kind="max_numeric_arg",
            description=f"Never commit {field_name} above {limit}" + (" (cumulative)." if cumulative else "."),
            params=params,
        )

    @classmethod
    def require_preview_for_writes(cls, min_effect: EffectClass = EffectClass.SOFT_HOLD) -> "HardRail":
        return cls(
            id="require_preview_for_writes",
            kind="require_preview",
            description="All mutating writes require preview=true and a valid confirm_token before commit.",
            params={"min_effect_rank": min_effect.rank},
        )

    @classmethod
    def require_human_approval_for_irreversible(cls) -> "HardRail":
        return cls(
            id="require_human_approval_for_irreversible",
            kind="require_human_approval",
            description="Irreversible actions require explicit human confirmation on the PreviewLease before commit.",
            params={"min_effect_rank": EffectClass.IRREVERSIBLE.rank},
        )

    @classmethod
    def block_tainted_egress(cls, *, allow_human_approved: bool = False) -> "HardRail":
        desc = (
            "Tainted branches require explicit human approval on a PreviewLease before mutating or external egress calls."
            if allow_human_approved
            else "Tainted branches may not perform mutating or external egress calls."
        )
        return cls(
            id="block_tainted_egress",
            kind="block_tainted_egress",
            description=desc,
            params={"allow_human_approved": bool(allow_human_approved)},
        )

    @classmethod
    def deny_domains(cls, domains: Iterable[str]) -> "HardRail":
        dlist = sorted(set(domains))
        return cls(
            id="deny_domains",
            kind="deny_domains",
            description=f"Never send data to denied domains: {', '.join(dlist)}.",
            params={"domains": dlist},
        )

    @classmethod
    def custom(
        cls,
        rail_id: str,
        description: str,
        check_fn: Callable[[str, Dict[str, Any], EffectClass], Optional[str]],
    ) -> "HardRail":
        """1-function pluggable rail hook (for OPA, Cedar, or custom domain policies).

        `check_fn(action, args, effect)` returns `None` to allow or an error message string to block.
        """
        return cls(id=rail_id, kind="custom", description=description, params={}, validator=check_fn)


def rail_state_key(rail: HardRail, current_ms: Optional[int] = None) -> tuple[str, Optional[int]]:
    win = rail.params.get("window_ms")
    if isinstance(win, int) and win > 0:
        t = now_ms() if current_ms is None else current_ms
        return f"rail:{rail.id}:{t // win}", win * 2
    return f"rail:{rail.id}", None


def evaluate_hard_rails(
    rails: List[HardRail],
    *,
    action: str,
    args: Dict[str, Any],
    effect: EffectClass,
    branch_tainted: bool,
    is_preview: bool,
    has_confirm_token: bool,
    human_approved: bool = False,
    is_external_egress: bool = False,
    cumulative_totals: Optional[Dict[str, float]] = None,
    state_store: Optional[Any] = None,
    current_ms: Optional[int] = None,
) -> Dict[str, tuple[str, float, float, Optional[int]]]:
    """Evaluate immutable Hard Rails.

    Returns `{rail_id: (state_key, increment, limit, ttl_ms)}` for atomic pre-execution
    reservation on `StateStore` (eliminates concurrent TOCTOU spend races).
    """
    pending_reservations: Dict[str, tuple[str, float, float, Optional[int]]] = {}
    domain_names: Optional[Set[str]] = None
    for rail in rails:
        k = rail.kind
        if k in ("require_preview", "require_human_approval"):
            min_rank = int(rail.params.get("min_effect_rank", EffectClass.SOFT_HOLD.rank))
            if effect.rank >= min_rank and not is_preview and not has_confirm_token:
                raise HardRailViolationError(
                    rail.id,
                    f"Action '{action}' ({effect.value}) requires preview before commit.",
                    f"Call {action}(..., preview=true) first to get a confirm_token, then commit.",
                )
        elif k == "block_tainted_egress":
            allow_human = bool(rail.params.get("allow_human_approved", False))
            if branch_tainted and (effect.is_mutating or is_external_egress) and not is_preview:
                if not (allow_human and has_confirm_token and human_approved):
                    hint = (
                        "Run preview=true and obtain explicit human approval before committing."
                        if allow_human
                        else "Extract safe fields via Reducer.extract() or Reducer.extract_spans() first."
                    )
                    raise HardRailViolationError(rail.id, f"Branch is tainted by untrusted data; '{action}' blocked.", hint)
        elif k == "max_numeric_arg":
            min_rank = int(rail.params.get("min_effect_rank", EffectClass.IDEMPOTENT.rank))
            if effect.rank < min_rank:
                continue
            fname = rail.params.get("field", "amount")
            limit = float(rail.params["max"])
            allow_neg = bool(rail.params.get("allow_negative", False))
            cumulative = bool(rail.params.get("cumulative", True))
            values = _extract_numeric_field_values(args, fname)
            if values:
                call_sum = 0.0
                for raw_v in values:
                    val = _coerce_strict_float(raw_v, fname, rail.id)
                    if not allow_neg and val < 0:
                        raise HardRailViolationError(rail.id, f"Negative value {val} rejected for '{fname}'.")
                    if val > limit:
                        raise HardRailViolationError(
                            rail.id,
                            f"Argument '{fname}'={val} exceeds hard limit {limit}.",
                            f"Reduce '{fname}' to <= {limit} or request human approval.",
                        )
                    call_sum += max(0.0, val)
                skey, ttl = rail_state_key(rail, current_ms=current_ms)
                prior = (cumulative_totals or {}).get(skey, 0.0) if cumulative else 0.0
                if cumulative and state_store is not None and is_preview:
                    prior = state_store.get(skey) or 0.0
                if (prior + call_sum) > limit:
                    raise HardRailViolationError(
                        rail.id,
                        f"Cumulative '{fname}' ({prior + call_sum:.2f}) exceeds hard limit {limit}.",
                        "Cannot split spend across multiple calls to bypass hard limit.",
                    )
                if cumulative and not is_preview:
                    pending_reservations[rail.id] = (skey, call_sum, limit, ttl)
        elif k == "deny_domains":
            denied = rail.params.get("domains", [])
            if denied:
                if domain_names is None:
                    domain_names = {_normalize_domain_name(name) for name in _DOMAIN_TOKEN_RE.findall(_canonicalize_for_domain_check(args))}
                for dom in denied:
                    norm_dom = _normalize_domain_name(dom)
                    if norm_dom and any(name == norm_dom or name.endswith(f".{norm_dom}") for name in domain_names):
                        raise HardRailViolationError(rail.id, f"Blocked reference to denied domain '{dom}'.")
        elif k == "custom":
            if rail.validator is None:
                raise HardRailViolationError(rail.id, "Custom rail has no host validator.")
            reason = rail.validator(action, deepcopy(args), effect)
            if reason:
                raise HardRailViolationError(rail.id, str(reason))
    return pending_reservations
