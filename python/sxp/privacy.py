"""Orthogonal Data Privacy (Bell-LaPadula) & Unified Deterministic Boundary Reducer.

Combines:
- `DataPolicy` & `Clearance`: monotonic classification/residency/purpose enforcement,
  `ephemeral` RAM-only isolation, and retention TTLs.
- `FieldRule`: strict primitive schema rules (`bool`, `int`, `float`, `enum`, `regex`).
- `Reducer`: single unified boundary sanitizer supporting:
  1. `.extract(raw, extractor)` — untrusted-to-trusted primitive reduction
  2. `.extract_spans(text, span_extractor)` — System 1 verbatim span-grounded extraction
  3. `.redact(raw, source_policy)` — deterministic PII scrubbing & declassification
  4. `.attest(raw, predicate_name, fn)` — zero-exposure boolean predicate attestation
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import hmac
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from .canonical import canonical_bytes, content_hash
from .types import DataClassification, PrivacyViolationError, SXPError, now_ms

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)?\d{3,4}[\s.-]?\d{4}(?!\d)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def _mask_pii(value: Any, fields: set[str]) -> Any:
    if isinstance(value, dict):
        return {key: "[PII_REDACTED]" if key in fields else _mask_pii(item, fields) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_mask_pii(item, fields) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class DataPolicy:
    classification: DataClassification = DataClassification.INTERNAL
    residency: Optional[str] = None
    allowed_purposes: Tuple[str, ...] = ()
    ephemeral: bool = False
    ttl_ms: Optional[int] = None
    pii_fields: Tuple[str, ...] = ()
    residencies: Tuple[str, ...] = ()

    @property
    def effective_residencies(self) -> Tuple[str, ...]:
        regions = set(self.residencies)
        if self.residency:
            if self.residency.startswith("conflict:"):
                regions.update(self.residency[9:].split("+"))
            else:
                regions.add(self.residency)
        return tuple(sorted(regions))

    def merge_watermark(self, other: "DataPolicy") -> "DataPolicy":
        if self == other:
            return self
        higher_cls = self.classification if self.classification.rank >= other.classification.rank else other.classification

        # Monotonic set-union of residencies: EU-only sinks still block ("eu","us"),
        # while a sink explicitly cleared for ("eu","us") or ("*") can synthesize cleanly!
        merged_res_set = tuple(sorted(set(self.effective_residencies) | set(other.effective_residencies)))
        merged_res_str = merged_res_set[0] if len(merged_res_set) == 1 else ("conflict:" + "+".join(merged_res_set) if merged_res_set else None)

        if not self.allowed_purposes:
            merged_purposes = other.allowed_purposes
        elif not other.allowed_purposes:
            merged_purposes = self.allowed_purposes
        else:
            common = sorted(set(self.allowed_purposes).intersection(other.allowed_purposes))
            merged_purposes = tuple(common) if common else ("__purpose_conflict__",)

        merged_pii = self.pii_fields if not other.pii_fields else (other.pii_fields if not self.pii_fields else tuple(sorted(set(self.pii_fields) | set(other.pii_fields))))
        if self.ttl_ms is None:
            merged_ttl = other.ttl_ms
        elif other.ttl_ms is None:
            merged_ttl = self.ttl_ms
        else:
            merged_ttl = min(self.ttl_ms, other.ttl_ms)

        return DataPolicy(
            classification=higher_cls,
            residency=merged_res_str,
            residencies=merged_res_set if len(merged_res_set) > 1 else (),
            allowed_purposes=merged_purposes,
            ephemeral=self.ephemeral or other.ephemeral,
            ttl_ms=merged_ttl,
            pii_fields=merged_pii,
        )

    def to_dict(self) -> Dict[str, Any]:
        regions = self.effective_residencies
        return {
            "classification": self.classification.value,
            "residency": ("conflict:" + "+".join(regions) if len(regions) > 1 else next(iter(regions), None)),
            **({"residencies": list(regions)} if len(regions) > 1 else {}),
            "allowed_purposes": list(self.allowed_purposes),
            "ephemeral": self.ephemeral,
            "ttl_ms": self.ttl_ms,
            "pii_fields": list(self.pii_fields),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DataPolicy":
        res_list = tuple(sorted(set(data.get("residencies") or ())))
        res_single = data.get("residency")
        return cls(
            classification=DataClassification(data.get("classification", "internal")),
            residency=res_single,
            residencies=res_list,
            allowed_purposes=tuple(data.get("allowed_purposes", ())),
            ephemeral=bool(data.get("ephemeral", False)),
            ttl_ms=data.get("ttl_ms"),
            pii_fields=tuple(data.get("pii_fields", ())),
        )


@dataclass(frozen=True, slots=True)
class Clearance:
    max_classification: DataClassification = DataClassification.RESTRICTED
    allowed_residencies: Tuple[str, ...] = ("*",)
    allowed_purposes: Tuple[str, ...] = ("*",)

    def intersect(self, other: "Clearance") -> "Clearance":
        return Clearance(
            min(self.max_classification, other.max_classification, key=lambda value: value.rank),
            tuple(sorted(_intersect_grants(self.allowed_residencies, other.allowed_residencies))),
            tuple(sorted(_intersect_grants(self.allowed_purposes, other.allowed_purposes))),
        )

    def permits(self, policy: DataPolicy, *, context_label: str = "sink", declared_purpose: Optional[str] = None) -> None:
        if policy.classification.rank > self.max_classification.rank:
            raise PrivacyViolationError(
                f"Data classified '{policy.classification.value}' cannot flow to {context_label} "
                f"(max clearance '{self.max_classification.value}').",
                f"Declassify via Reducer.redact() or Reducer.attest() before sending to {context_label}.",
            )
        req_res = policy.effective_residencies
        if req_res and "*" not in self.allowed_residencies:
            missing = sorted(set(req_res) - set(self.allowed_residencies))
            if missing:
                raise PrivacyViolationError(
                    f"Data requires residencies {list(req_res)} (unpermitted: {missing}) for {context_label} "
                    f"(allowed: {list(self.allowed_residencies)})."
                )
        if policy.allowed_purposes:
            if "__purpose_conflict__" in policy.allowed_purposes:
                raise PrivacyViolationError(f"Branch combines disjoint allowed_purposes and cannot egress to {context_label}.")
            if declared_purpose is not None:
                if declared_purpose not in policy.allowed_purposes:
                    raise PrivacyViolationError(
                        f"Data is purpose-bound to {list(policy.allowed_purposes)}; unauthorized for '{declared_purpose}'."
                    )
            elif "*" not in self.allowed_purposes:
                if not set(self.allowed_purposes).intersection(policy.allowed_purposes):
                    raise PrivacyViolationError(
                        f"Data purposes {list(policy.allowed_purposes)} do not overlap {context_label} purposes {list(self.allowed_purposes)}."
                    )

    def can_access(self, policy: DataPolicy, *, declared_purpose: Optional[str] = None) -> bool:
        try:
            self.permits(policy, declared_purpose=declared_purpose)
            return True
        except PrivacyViolationError:
            return False

    def attenuate(
        self,
        *,
        max_classification: Optional[DataClassification] = None,
        allowed_residencies: Optional[Iterable[str]] = None,
        allowed_purposes: Optional[Iterable[str]] = None,
    ) -> "Clearance":
        new_cls = self.max_classification if max_classification is None else max_classification
        if new_cls.rank > self.max_classification.rank:
            raise PrivacyViolationError(
                f"Cannot escalate clearance from {self.max_classification.value} to {new_cls.value}."
            )
        new_res = self.allowed_residencies if allowed_residencies is None else tuple(sorted(set(allowed_residencies)))
        if "*" not in self.allowed_residencies and ("*" in new_res or not set(new_res).issubset(self.allowed_residencies)):
            raise PrivacyViolationError(f"Cannot widen allowed_residencies {list(new_res)} beyond {list(self.allowed_residencies)}.")
        new_purp = self.allowed_purposes if allowed_purposes is None else tuple(sorted(set(allowed_purposes)))
        if "*" not in self.allowed_purposes and ("*" in new_purp or not set(new_purp).issubset(self.allowed_purposes)):
            raise PrivacyViolationError(f"Cannot widen allowed_purposes {list(new_purp)} beyond {list(self.allowed_purposes)}.")
        return Clearance(max_classification=new_cls, allowed_residencies=new_res, allowed_purposes=new_purp)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "max_classification": self.max_classification.value,
            "allowed_residencies": list(self.allowed_residencies),
            "allowed_purposes": list(self.allowed_purposes),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Clearance":
        return cls(
            max_classification=DataClassification(data.get("max_classification", "restricted")),
            allowed_residencies=tuple(data.get("allowed_residencies", ("*",))),
            allowed_purposes=tuple(data.get("allowed_purposes", ("*",))),
        )


DEFAULT_CLEARANCE = Clearance()
DEFAULT_POLICY = DataPolicy()


def _intersect_grants(left: Iterable[str], right: Iterable[str]) -> Set[str]:
    left_set, right_set = set(left), set(right)
    if "*" in left_set:
        return right_set
    if "*" in right_set:
        return left_set
    return left_set & right_set


@dataclass(frozen=True, slots=True)
class FieldRule:
    """Strict primitive field rule (blocks arbitrary free-form prose across trust boundaries)."""

    kind: str  # "bool" | "int" | "float" | "enum" | "regex"
    allowed: Optional[List[Any]] = None
    pattern: Optional[str] = None
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    max_length: int = 64

    def validate(self, name: str, value: Any) -> Any:
        if self.kind == "bool":
            if not isinstance(value, bool):
                raise SXPError("REDUCER_SCHEMA", f"Field '{name}' must be bool.")
            return value
        if self.kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                raise SXPError("REDUCER_SCHEMA", f"Field '{name}' must be int.")
            if (self.min_value is not None and value < self.min_value) or (self.max_value is not None and value > self.max_value):
                raise SXPError("REDUCER_SCHEMA", f"Field '{name}'={value} out of bounds.")
            return value
        if self.kind == "float":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise SXPError("REDUCER_SCHEMA", f"Field '{name}' must be float.")
            fval = float(value)
            if (self.min_value is not None and fval < self.min_value) or (self.max_value is not None and fval > self.max_value):
                raise SXPError("REDUCER_SCHEMA", f"Field '{name}'={fval} out of bounds.")
            return fval
        if self.kind == "enum":
            if not self.allowed or value not in self.allowed:
                raise SXPError("REDUCER_SCHEMA", f"Field '{name}'={value!r} not in {self.allowed}.")
            return value
        if self.kind == "regex":
            if not isinstance(value, str) or len(value) > self.max_length:
                raise SXPError("REDUCER_SCHEMA", f"Field '{name}' must be string <= {self.max_length} chars.")
            if not self.pattern or not re.fullmatch(self.pattern, value):
                raise SXPError("REDUCER_SCHEMA", f"Field '{name}' failed regex '{self.pattern}'.")
            return value
        raise SXPError("REDUCER_SCHEMA", f"Unsupported FieldRule kind '{self.kind}'.")


@dataclass(frozen=True, slots=True)
class VerifiedSpan:
    field: str
    start: int
    end: int
    verbatim: str
    value: Any


def scrub_pii_text(text: str) -> str:
    text = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    text = _SSN_RE.sub("[REDACTED_SSN]", text)
    text = _CARD_RE.sub("[REDACTED_CARD]", text)
    return _PHONE_RE.sub("[REDACTED_PHONE]", text)


def scrub_pii_value(value: Any, *, drop_fields: Set[str], mask_fields: Set[str]) -> Any:
    if isinstance(value, str):
        return scrub_pii_text(value)
    if isinstance(value, list):
        return [scrub_pii_value(v, drop_fields=drop_fields, mask_fields=mask_fields) for v in value]
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if k in mask_fields else scrub_pii_value(v, drop_fields=drop_fields, mask_fields=mask_fields))
            for k, v in value.items()
            if k not in drop_fields
        }
    return value


class Reducer:
    """Unified deterministic boundary sanitizer (integrity + confidentiality + System 1 spans)."""

    def __init__(
        self,
        schema: Optional[Dict[str, FieldRule]] = None,
        *,
        drop_fields: Iterable[str] = (),
        mask_fields: Iterable[str] = (),
        scrub_patterns: bool = True,
        target_classification: DataClassification = DataClassification.PUBLIC,
        target_residency: Optional[str] = None,
    ) -> None:
        self.schema = schema or {}
        self.drop_fields = set(drop_fields)
        self.mask_fields = set(mask_fields)
        self.scrub_patterns = scrub_patterns
        self.target_classification = target_classification
        self.target_residency = target_residency

    def extract(self, raw_payload: Any, extractor: Callable[[Any], Dict[str, Any]]) -> Dict[str, Any]:
        """Reduce untrusted data into strictly validated schema primitives (blocks free-form prose)."""
        if not self.schema:
            raise SXPError("REDUCER_SCHEMA", "Reducer.extract() requires a FieldRule schema.")
        extracted = extractor(raw_payload)
        if not isinstance(extracted, dict):
            raise SXPError("REDUCER_SCHEMA", "Extractor must return a dict.")
        extra = set(extracted.keys()) - set(self.schema.keys())
        if extra:
            raise SXPError("REDUCER_SCHEMA", f"Rejected unexpected fields: {sorted(extra)}.")
        out: Dict[str, Any] = {}
        for k, rule in self.schema.items():
            if k not in extracted:
                raise SXPError("REDUCER_SCHEMA", f"Missing required field '{k}'.")
            out[k] = rule.validate(k, extracted[k])
        return out

    def extract_spans(
        self,
        source_text: str,
        span_extractor: Callable[[str], Dict[str, Any]],
    ) -> Tuple[Dict[str, Any], List[VerifiedSpan]]:
        """Span-grounded System 1 extraction: verifies every value against `source_text[start:end]`."""
        if not self.schema:
            raise SXPError("REDUCER_SCHEMA", "Reducer.extract_spans() requires a FieldRule schema.")
        if not isinstance(source_text, str):
            raise SXPError("SPAN_SOURCE_TYPE", "extract_spans() requires string source_text.")
        extracted = span_extractor(source_text)
        if not isinstance(extracted, dict):
            raise SXPError("REDUCER_SCHEMA", "Span extractor must return a dict.")
        extra = set(extracted.keys()) - set(self.schema.keys())
        if extra:
            raise SXPError("REDUCER_SCHEMA", f"Rejected unexpected fields: {sorted(extra)}.")

        sanitized: Dict[str, Any] = {}
        spans: List[VerifiedSpan] = []
        n = len(source_text)
        for fname, rule in self.schema.items():
            if fname not in extracted:
                raise SXPError("REDUCER_SCHEMA", f"Missing required span for '{fname}'.")
            entry = extracted[fname]
            if not isinstance(entry, (tuple, list)) or len(entry) not in (2, 3):
                raise SXPError("SPAN_FORMAT", f"Span for '{fname}' must be (start, end[, value]).")
            start, end = int(entry[0]), int(entry[1])
            if start < 0 or end <= start or end > n:
                raise SXPError("SPAN_OUT_OF_BOUNDS", f"Span ({start}, {end}) out of bounds for length {n}.")
            verbatim = source_text[start:end]
            explicit = entry[2] if len(entry) == 3 else ...
            parsed = self._parse_verbatim(rule, verbatim, explicit)
            val = rule.validate(fname, parsed)
            sanitized[fname] = val
            spans.append(VerifiedSpan(field=fname, start=start, end=end, verbatim=verbatim, value=val))
        return sanitized, spans

    @staticmethod
    def _parse_verbatim(rule: FieldRule, verbatim: str, explicit: Any) -> Any:
        raw_s = verbatim.strip()
        try:
            if rule.kind == "int":
                parsed = int(re.sub(r"[,$\s£€]", "", raw_s))
                if explicit is not ... and explicit != parsed:
                    raise SXPError("SPAN_GROUNDING_MISMATCH", f"Int {explicit!r} != verbatim {verbatim!r}.")
                return parsed
            if rule.kind == "float":
                parsed_f = float(re.sub(r"[,$\s£€]", "", raw_s))
                if explicit is not ... and abs(float(explicit) - parsed_f) > 1e-9:
                    raise SXPError("SPAN_GROUNDING_MISMATCH", f"Float {explicit!r} != verbatim {verbatim!r}.")
                return parsed_f
            if rule.kind == "bool":
                low = raw_s.lower()
                if low not in ("true", "false", "yes", "no", "1", "0"):
                    raise SXPError("SPAN_PARSE_ERROR", f"Invalid bool span {verbatim!r}.")
                parsed_b = low in ("true", "yes", "1")
                if explicit is not ... and explicit != parsed_b:
                    raise SXPError("SPAN_GROUNDING_MISMATCH", f"Bool {explicit!r} != verbatim {verbatim!r}.")
                return parsed_b
            if rule.kind == "enum":
                if explicit is not ... and str(explicit).lower() != raw_s.lower():
                    raise SXPError("SPAN_GROUNDING_MISMATCH", f"Enum {explicit!r} != verbatim {verbatim!r}.")
                if rule.allowed:
                    for item in rule.allowed:
                        if str(item).lower() == raw_s.lower():
                            return item
                return raw_s
            # regex
            if explicit is not ... and explicit != verbatim and explicit != raw_s:
                raise SXPError("SPAN_GROUNDING_MISMATCH", f"Value {explicit!r} != verbatim {verbatim!r}.")
            return raw_s
        except SXPError:
            raise
        except Exception as exc:
            raise SXPError("SPAN_PARSE_ERROR", f"Failed parsing {verbatim!r}: {exc}") from exc

    def redact(self, raw_payload: Any, *, source_policy: Optional[DataPolicy] = None) -> Tuple[Any, DataPolicy]:
        drops = set(self.drop_fields)
        if source_policy and source_policy.pii_fields:
            drops.update(source_policy.pii_fields)
        if self.scrub_patterns:
            cleaned = scrub_pii_value(raw_payload, drop_fields=drops, mask_fields=self.mask_fields)
        elif isinstance(raw_payload, dict):
            cleaned = {k: ("[REDACTED]" if k in self.mask_fields else v) for k, v in raw_payload.items() if k not in drops}
        else:
            cleaned = raw_payload
        out_policy = DataPolicy(
            classification=self.target_classification,
            residency=self.target_residency,
            allowed_purposes=source_policy.allowed_purposes if source_policy else (),
            ephemeral=False,
        )
        return cleaned, out_policy

    @staticmethod
    def attest(
        raw_payload: Any,
        *,
        predicate_name: str,
        predicate_fn: Callable[[Any], bool],
        signing_secret: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        body = {
            "predicate": predicate_name,
            "satisfied": bool(predicate_fn(raw_payload)),
            "disclosure_tier": "predicate_only",
            "commitment_hash": content_hash(raw_payload),
            "issued_at_ms": now_ms(),
        }
        sig = (
            "hmac-sha256:" + hmac.new(signing_secret, canonical_bytes(body), hashlib.sha256).hexdigest()
            if signing_secret is not None
            else None
        )
        return {**body, "attestation_quote": sig}
