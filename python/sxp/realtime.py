"""Live Assumption Leases, structured mid-call Elicitation, and Control Signals."""
from __future__ import annotations
from dataclasses import dataclass, field
import secrets
from typing import Any, Callable, Dict, List, Optional, Set
from .canonical import content_hash
from .privacy import FieldRule
from .types import ProfileDescriptor, SXPError, now_ms

CORE_PROFILE = "sxp:core/0.1"
PROFILE_REALTIME = "profile:realtime/0.1"


def negotiate_0rtt_profile(local_supported: List[str], remote_supported: List[str]) -> ProfileDescriptor:
    remote_set = set(remote_supported)
    for candidate in local_supported:
        if candidate in remote_set:
            return ProfileDescriptor(active=candidate, supported=list(local_supported))
    return ProfileDescriptor(active=CORE_PROFILE, supported=list(local_supported))


def enforce_invariant_dominance(profile_payload: Dict[str, Any]) -> None:
    forbidden = {"bypass_rails", "override_taint", "clear_taint", "disable_budget", "downgrade_effect"}
    present = forbidden.intersection(profile_payload.keys())
    if present:
        raise SXPError(
            "INVARIANT_DOMINANCE_VIOLATION",
            f"Profile payload attempted to override core invariants: {sorted(present)}.",
        )


@dataclass(slots=True)
class AssumptionLease:
    lease_id: str
    predicate_key: str
    expected_hash: str
    causal_node_id: str
    expires_at_ms: int
    active: bool = True


@dataclass(slots=True)
class ElicitationRequest:
    elicit_id: str
    source_id: str
    prompt: str
    kind: str = "input"  # "disambiguate" | "consent" | "2fa" | "input"
    input_schema: Dict[str, Any] = field(default_factory=dict)
    field_rules: Dict[str, FieldRule] = field(default_factory=dict)
    expires_at_ms: int = 0
    status: str = "pending"
    response: Optional[Dict[str, Any]] = None

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "elicit_id": self.elicit_id,
            "source_id": self.source_id,
            "kind": self.kind,
            "prompt": self.prompt,
            "input_schema": self.input_schema,
            "status": self.status,
            "expires_at_ms": self.expires_at_ms,
        }


@dataclass(slots=True)
class ControlSignal:
    kind: str  # "abort" | "steer" | "invalidate_lease" | "elicit"
    payload: Dict[str, Any]
    issued_at_ms: int = field(default_factory=now_ms)


class RealtimeControlPlane:
    def __init__(self) -> None:
        self.leases: Dict[str, AssumptionLease] = {}
        self.elicitations: Dict[str, ElicitationRequest] = {}
        self.inbox: List[ControlSignal] = []

    def send_signal(self, signal: ControlSignal) -> None:
        self.inbox.append(signal)

    def register_lease(
        self,
        *,
        predicate_key: str,
        expected_value: Any,
        causal_node_id: str,
        ttl_ms: int = 60_000,
        current_ms: Optional[int] = None,
    ) -> AssumptionLease:
        t = now_ms() if current_ms is None else current_ms
        lease = AssumptionLease(
            lease_id=f"lease_{secrets.token_hex(6)}",
            predicate_key=predicate_key,
            expected_hash=content_hash(expected_value),
            causal_node_id=causal_node_id,
            expires_at_ms=t + ttl_ms,
        )
        if len(self.leases) >= 4096:
            self.leases = {key: value for key, value in self.leases.items() if value.active and value.expires_at_ms >= t}
            if len(self.leases) >= 4096:
                raise SXPError("LEASE_CAPACITY", "Too many outstanding assumption leases.")
        self.leases[lease.lease_id] = lease
        return lease

    def observe_world_change(
        self,
        predicate_key: str,
        new_value: Any,
        *,
        dag_descendants_fn: Callable[[str], Set[str]],
        current_ms: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        t = now_ms() if current_ms is None else current_ms
        new_hash = content_hash(new_value)
        invalidations: List[Dict[str, Any]] = []
        for lease in self.leases.values():
            if not lease.active or lease.predicate_key != predicate_key:
                continue
            if t > lease.expires_at_ms or lease.expected_hash != new_hash:
                lease.active = False
                affected = sorted(dag_descendants_fn(lease.causal_node_id))
                ev = {"lease_id": lease.lease_id, "predicate_key": predicate_key, "affected_nodes": affected}
                invalidations.append(ev)
                self.send_signal(ControlSignal(kind="invalidate_lease", payload=ev, issued_at_ms=t))
        return invalidations

    def create_elicitation(
        self,
        *,
        source_id: str,
        prompt: str,
        kind: str = "input",
        input_schema: Optional[Dict[str, Any]] = None,
        field_rules: Optional[Dict[str, FieldRule]] = None,
        ttl_ms: int = 300_000,
        current_ms: Optional[int] = None,
    ) -> ElicitationRequest:
        t = now_ms() if current_ms is None else current_ms
        req = ElicitationRequest(
            elicit_id=f"elicit_{secrets.token_hex(6)}",
            source_id=source_id,
            prompt=prompt,
            kind=kind,
            input_schema=dict(input_schema or {}),
            field_rules=dict(field_rules or {}),
            expires_at_ms=t + ttl_ms,
        )
        if len(self.elicitations) >= 4096:
            self.elicitations = {key: value for key, value in self.elicitations.items()
                                 if value.status == "pending" and value.expires_at_ms >= t}
            if len(self.elicitations) >= 4096:
                raise SXPError("ELICIT_CAPACITY", "Too many pending elicitations.")
        self.elicitations[req.elicit_id] = req
        self.send_signal(ControlSignal(kind="elicit", payload=req.to_public_dict(), issued_at_ms=t))
        return req

    def resolve_elicitation(
        self,
        elicit_id: str,
        response: Optional[Dict[str, Any]],
        *,
        declined: bool = False,
        current_ms: Optional[int] = None,
    ) -> ElicitationRequest:
        req = self.elicitations.get(elicit_id)
        if req is None or req.status != "pending":
            raise SXPError("ELICIT_INVALID", f"Elicitation '{elicit_id}' is unknown or already resolved.")
        t = now_ms() if current_ms is None else current_ms
        if t > req.expires_at_ms:
            req.status = "expired"
            raise SXPError("ELICIT_EXPIRED", f"Elicitation '{elicit_id}' expired.")
        if declined:
            req.status = "declined"
            return req
        if response is None or not isinstance(response, dict):
            raise SXPError("ELICIT_INVALID", "Elicitation response must be a JSON object.")
        if req.field_rules:
            validated: Dict[str, Any] = {}
            extra = set(response.keys()) - set(req.field_rules.keys())
            if extra:
                raise SXPError("ELICIT_SCHEMA", f"Unexpected elicitation fields: {sorted(extra)}.")
            for k, rule in req.field_rules.items():
                if k not in response:
                    raise SXPError("ELICIT_SCHEMA", f"Missing required elicitation field '{k}'.")
                validated[k] = rule.validate(k, response[k])
            req.response = validated
        else:
            req.response = dict(response)
        req.status = "resolved"
        return req
