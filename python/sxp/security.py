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
from typing import Any, Dict, Iterable, List, Optional, Set
from .canonical import canonical_bytes
from .privacy import DEFAULT_CLEARANCE, Clearance
from .types import (
    CapabilityEscalationError,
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

    def verify(self, secret: bytes) -> bool:
        if not self.signature or not self.signature.startswith("hmac-sha256:"):
            return False
        expected = hmac.new(secret, canonical_bytes(self.canonical_payload()), hashlib.sha256).hexdigest()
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
        capped_effect = self.max_effect if self.max_effect.rank <= EffectClass.SOFT_HOLD.rank else EffectClass.SOFT_HOLD
        return Capability(
            allowed_actions=set(self.allowed_actions),
            allowed_scopes=set(self.allowed_scopes),
            max_effect=capped_effect,
            taint=TaintLevel.UNTRUSTED_DATA,
            expires_at_ms=self.expires_at_ms,
            issuer=self.issuer,
            subject=self.subject,
            credential_ref=None,
            credential_scopes=set(),
            clearance=self.clearance,
        )

    def permits(self, action: str, effect: EffectClass, scope: Optional[str] = None, current_ms: Optional[int] = None) -> None:
        if self.expires_at_ms is not None and (now_ms() if current_ms is None else current_ms) > self.expires_at_ms:
            raise CapabilityEscalationError("Capability token has expired.", "Request a renewed capability.")
        if "*" not in self.allowed_actions and action not in self.allowed_actions:
            raise CapabilityEscalationError(f"Action '{action}' is not in allowed_actions {sorted(self.allowed_actions)}.")
        if scope is not None and "*" not in self.allowed_scopes and scope not in self.allowed_scopes:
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
        return cls(
            token_id=data["token_id"],
            issuer=data["issuer"],
            subject=data["subject"],
            taint=TaintLevel(data["taint"]),
            allowed_actions=set(data["allowed_actions"]),
            allowed_scopes=set(data["allowed_scopes"]),
            max_effect=EffectClass(data["max_effect"]),
            expires_at_ms=data.get("expires_at_ms"),
            credential_ref=data.get("credential_ref"),
            credential_scopes=set(data.get("credential_scopes", [])),
            clearance=Clearance.from_dict(data["clearance"]) if data.get("clearance") else Clearance(),
            signature=data.get("signature"),
        )


@dataclass(slots=True)
class _VaultEntry:
    credential_ref: str
    app_id: str
    secret_payload: Any
    granted_scopes: Set[str]
    expires_at_ms: Optional[int] = None
    revoked: bool = False


class CredentialVault:
    """Edge-only credential store. Raw OAuth tokens / API keys never enter HandleStore,
    CoreEnvelope, CausalDAG, or model contexts."""

    def __init__(self) -> None:
        self._entries: Dict[str, _VaultEntry] = {}

    def register(
        self,
        credential_ref: str,
        *,
        app_id: str,
        secret_payload: Any,
        granted_scopes: Iterable[str],
        expires_at_ms: Optional[int] = None,
    ) -> str:
        self._entries[credential_ref] = _VaultEntry(
            credential_ref=credential_ref,
            app_id=app_id,
            secret_payload=secret_payload,
            granted_scopes=set(granted_scopes),
            expires_at_ms=expires_at_ms,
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
        if entry.expires_at_ms is not None and (now_ms() if current_ms is None else current_ms) > entry.expires_at_ms:
            raise CapabilityEscalationError(f"Credential '{cap.credential_ref}' has expired.")
        if "*" not in cap.credential_scopes and not req_set.issubset(cap.credential_scopes):
            raise CapabilityEscalationError(
                f"Capability credential_scopes {sorted(cap.credential_scopes)} missing {sorted(req_set - cap.credential_scopes)}."
            )
        if "*" not in entry.granted_scopes and not req_set.issubset(entry.granted_scopes):
            raise CapabilityEscalationError(
                f"Vault credential lacks required scopes {sorted(req_set - entry.granted_scopes)}."
            )
        return entry.secret_payload

    def active_secret_strings(self) -> List[str]:
        out: List[str] = []
        for entry in self._entries.values():
            if not entry.revoked and isinstance(entry.secret_payload, str) and len(entry.secret_payload) >= 6:
                out.append(entry.secret_payload)
        return out

    def scrub_secrets(self, value: Any, secrets_list: Optional[List[str]] = None) -> Any:
        """Prevent reflected/echoed secrets from entering HandleStore, L0, or LLM prompts."""
        slist = self.active_secret_strings() if secrets_list is None else secrets_list
        if not slist:
            return value
        if isinstance(value, str):
            out = value
            for s in slist:
                if s in out:
                    out = out.replace(s, "[REDACTED_SECRET]")
            return out
        if isinstance(value, list):
            return [self.scrub_secrets(v, slist) for v in value]
        if isinstance(value, dict):
            return {k: self.scrub_secrets(v, slist) for k, v in value.items()}
        return value


_NUM_STR_CLEAN_RE = re.compile(r"[,$\s£€_]")
_CTRL_AND_ZERO_WIDTH_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\ufeff]")


def _extract_numeric_field_values(obj: Any, field_name: str, _depth: int = 0) -> List[Any]:
    """Recursively find all values for `field_name` across nested dicts/lists (bounded depth)."""
    if _depth > 12:
        return []
    target_norm = unicodedata.normalize("NFKC", field_name).lower()
    found: List[Any] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if unicodedata.normalize("NFKC", str(k)).lower() == target_norm:
                found.append(v)
            if isinstance(v, (dict, list)):
                found.extend(_extract_numeric_field_values(v, field_name, _depth + 1))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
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


def _canonicalize_for_domain_check(obj: Any, _depth: int = 0) -> str:
    if _depth > 12:
        return ""
    if isinstance(obj, str):
        s = obj
        for _ in range(3):
            unq = urllib.parse.unquote(s)
            if unq == s:
                break
            s = unq
        s = _CTRL_AND_ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", s)).lower()
        # Also decode any xn-- punycode labels present in URLs/hostnames
        parts = [s]
        for token in re.findall(r"xn--[a-z0-9\-\.]+", s):
            try:
                parts.append(token.encode("ascii").decode("idna").lower())
            except Exception:
                pass
        return " ".join(parts)
    if isinstance(obj, dict):
        return " ".join(_canonicalize_for_domain_check(k, _depth + 1) + " " + _canonicalize_for_domain_check(v, _depth + 1) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return " ".join(_canonicalize_for_domain_check(v, _depth + 1) for v in obj)
    return ""


@dataclass(slots=True)
class HardRail:
    id: str
    kind: str  # "max_numeric_arg" | "require_preview" | "require_human_approval" | "block_tainted_egress" | "deny_domains"
    description: str
    params: Dict[str, Any] = field(default_factory=dict)
    signature: Optional[str] = None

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
    def max_spend(cls, limit: float, field_name: str = "amount", *, cumulative: bool = True, allow_negative: bool = False) -> "HardRail":
        return cls(
            id=f"max_{field_name}_{limit}",
            kind="max_numeric_arg",
            description=f"Never commit {field_name} above {limit}" + (" (cumulative)." if cumulative else "."),
            params={"field": field_name, "max": float(limit), "cumulative": bool(cumulative), "allow_negative": bool(allow_negative)},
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
    def block_tainted_egress(cls) -> "HardRail":
        return cls(
            id="block_tainted_egress",
            kind="block_tainted_egress",
            description="Tainted branches may not perform mutating or external egress calls.",
            params={},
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


def evaluate_hard_rails(
    rails: List[HardRail],
    *,
    action: str,
    args: Dict[str, Any],
    effect: EffectClass,
    branch_tainted: bool,
    is_preview: bool,
    has_confirm_token: bool,
    is_external_egress: bool = False,
    cumulative_totals: Optional[Dict[str, float]] = None,
) -> Dict[str, float]:
    """Evaluate immutable Hard Rails. Returns per-rail numeric increments to commit upon success."""
    pending_increments: Dict[str, float] = {}
    canon_text: Optional[str] = None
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
            if branch_tainted and (effect.is_mutating or is_external_egress) and not is_preview:
                raise HardRailViolationError(
                    rail.id,
                    f"Branch is tainted by untrusted data; '{action}' blocked.",
                    "Extract safe fields via Reducer.extract() or Reducer.extract_spans() first.",
                )
        elif k == "max_numeric_arg":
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
                prior = (cumulative_totals or {}).get(rail.id, 0.0) if cumulative else 0.0
                if cumulative and (prior + call_sum) > limit:
                    raise HardRailViolationError(
                        rail.id,
                        f"Cumulative '{fname}' ({prior + call_sum:.2f}) exceeds hard limit {limit}.",
                        "Cannot split spend across multiple calls to bypass hard limit.",
                    )
                if cumulative and not is_preview:
                    pending_increments[rail.id] = call_sum
        elif k == "deny_domains":
            denied = rail.params.get("domains", [])
            if denied:
                if canon_text is None:
                    canon_text = _canonicalize_for_domain_check(args)
                for dom in denied:
                    norm_dom = unicodedata.normalize("NFKC", dom).lower().strip(".")
                    if norm_dom and norm_dom in canon_text:
                        raise HardRailViolationError(rail.id, f"Blocked reference to denied domain '{dom}'.")
    return pending_increments
