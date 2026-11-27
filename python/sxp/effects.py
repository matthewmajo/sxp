"""Side-effect management: CAS state-hashed preview leases, human approval gates, & LIFO rollback."""
from __future__ import annotations
from dataclasses import dataclass
import secrets
from typing import Any, Callable, Dict, List, Optional
from .canonical import content_hash
from .types import EffectClass, SXPError, StateDriftError, now_ms


@dataclass(slots=True)
class PreviewLease:
    confirm_token: str
    action: str
    args_hash: str
    state_hash: str
    impact_summary: str
    effect: EffectClass
    expires_at_ms: int
    requires_human_approval: bool = False
    human_approved: bool = False
    approved_by: Optional[str] = None
    bound_subject: Optional[str] = None
    bound_branch: Optional[str] = None
    consumed: bool = False

    @property
    def status(self) -> str:
        if self.consumed:
            return "consumed"
        if self.requires_human_approval and not self.human_approved:
            return "pause_for_human"
        return "ready_to_commit"

    def approve(self, approver: str = "user") -> None:
        self.human_approved = True
        self.approved_by = approver

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "preview": True,
            "status": self.status,
            "action": self.action,
            "effect": self.effect.value,
            "impact_summary": self.impact_summary,
            "confirm_token": self.confirm_token,
            "state_hash": self.state_hash,
            "requires_human_approval": self.requires_human_approval,
            "human_approved": self.human_approved,
            "expires_at_ms": self.expires_at_ms,
        }


@dataclass(slots=True)
class CompensationRecord:
    handle_id: str
    action: str
    effect: EffectClass
    undo_fn: Callable[[], Any]
    rolled_back: bool = False


class EffectCoordinator:
    def __init__(self) -> None:
        self._leases: Dict[str, PreviewLease] = {}
        self._compensations: List[CompensationRecord] = []

    def create_preview_lease(
        self,
        *,
        action: str,
        args: Dict[str, Any],
        current_state: Any,
        impact_summary: str,
        effect: EffectClass,
        requires_human_approval: bool = False,
        bound_subject: Optional[str] = None,
        bound_branch: Optional[str] = None,
        ttl_ms: int = 30_000,
        current_ms: Optional[int] = None,
    ) -> PreviewLease:
        t = now_ms() if current_ms is None else current_ms
        token = f"cfm_{secrets.token_hex(12)}"
        lease = PreviewLease(
            confirm_token=token,
            action=action,
            args_hash=content_hash(args),
            state_hash=content_hash(current_state),
            impact_summary=impact_summary,
            effect=effect,
            expires_at_ms=t + ttl_ms,
            requires_human_approval=requires_human_approval,
            bound_subject=bound_subject,
            bound_branch=bound_branch,
        )
        if len(self._leases) >= 4096:
            self._leases = {key: value for key, value in self._leases.items() if value.expires_at_ms >= t}
            if len(self._leases) >= 4096:
                raise SXPError("LEASE_CAPACITY", "Too many outstanding previews.")
        self._leases[token] = lease
        return lease

    def approve_lease(self, confirm_token: str, approver: str = "user") -> PreviewLease:
        lease = self._leases.get(confirm_token)
        if lease is None or lease.consumed or now_ms() > lease.expires_at_ms:
            raise StateDriftError("Unknown or already-consumed preview confirm_token.")
        lease.approve(approver=approver)
        return lease

    def verify_and_consume_lease(
        self,
        confirm_token: str,
        *,
        action: str,
        args: Dict[str, Any],
        current_state: Any,
        caller_subject: Optional[str] = None,
        caller_branch: Optional[str] = None,
        current_ms: Optional[int] = None,
    ) -> PreviewLease:
        lease = self._leases.get(confirm_token)
        if lease is None or lease.consumed:
            raise StateDriftError("Preview confirm_token is unknown or already consumed.")
        t = now_ms() if current_ms is None else current_ms
        if t > lease.expires_at_ms:
            raise StateDriftError("Preview lease expired before commit.")
        if lease.bound_subject is not None and caller_subject is not None and lease.bound_subject != caller_subject:
            raise StateDriftError("Preview confirm_token belongs to a different agent subject.")
        if lease.bound_branch is not None and caller_branch is not None and lease.bound_branch != caller_branch:
            raise StateDriftError("Preview confirm_token belongs to a different execution branch.")
        if lease.action != action or lease.args_hash != content_hash(args):
            raise StateDriftError("Commit action or arguments differ from previewed payload.")
        if lease.state_hash != content_hash(current_state):
            raise StateDriftError("Underlying target state changed since preview (TOCTOU drift).")
        if lease.requires_human_approval and not lease.human_approved:
            raise SXPError(
                "HUMAN_APPROVAL_REQUIRED",
                f"PreviewLease '{confirm_token}' for '{action}' awaits explicit human approval.",
                "Present impact_summary to the user and call kernel.approve_preview(confirm_token) before committing.",
            )
        del self._leases[confirm_token]
        lease.consumed = True
        return lease

    def register_compensation(self, *, action: str, effect: EffectClass, undo_fn: Callable[[], Any]) -> str:
        hid = f"undo_{secrets.token_hex(8)}"
        self._compensations.append(CompensationRecord(handle_id=hid, action=action, effect=effect, undo_fn=undo_fn))
        return hid

    def rollback_handle(self, handle_id: str) -> bool:
        for rec in reversed(self._compensations):
            if rec.handle_id == handle_id and not rec.rolled_back:
                rec.undo_fn()
                rec.rolled_back = True
                return True
        return False

    def rollback_all_lifo(self) -> Dict[str, Any]:
        rolled, errors = [], []
        for rec in reversed(self._compensations):
            if rec.rolled_back:
                continue
            try:
                rec.undo_fn()
                rec.rolled_back = True
                rolled.append(rec.handle_id)
            except Exception as exc:
                errors.append({"handle_id": rec.handle_id, "error": str(exc)})
        return {"rolled_back": rolled, "errors": errors}
