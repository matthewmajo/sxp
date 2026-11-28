"""Side-effect management: CAS state-hashed preview leases, human approval gates, & LIFO rollback."""
from __future__ import annotations
from dataclasses import asdict, dataclass
import secrets
import threading
from typing import Any, Callable, Dict, List, Optional
from .canonical import content_hash
from .state import MemoryStateStore, StateStore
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
    subject: str
    branch: str
    undo_fn: Callable[[], Any]
    on_rollback: Optional[Callable[[], Any]] = None
    rolled_back: bool = False


class EffectCoordinator:
    def __init__(self, state_store: Optional[StateStore] = None) -> None:
        self._state = state_store if state_store is not None else MemoryStateStore()
        self._ephemeral = MemoryStateStore()
        self._undo_lock = threading.RLock()
        self._compensations: List[CompensationRecord] = []

    def _load_lease(self, token: str) -> Optional[PreviewLease]:
        data = self._lease_store(token).get(f"lease:{token}")
        if data is None:
            return None
        return PreviewLease(**{**data, "effect": EffectClass(data["effect"])})

    def _lease_store(self, token: str) -> StateStore:
        return self._ephemeral if token.startswith("cfm_ram_") else self._state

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
        ephemeral: bool = False,
    ) -> PreviewLease:
        t = now_ms() if current_ms is None else current_ms
        token = ("cfm_ram_" if ephemeral else "cfm_") + secrets.token_hex(12)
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
        self._lease_store(token).set(f"lease:{token}", asdict(lease), ttl_ms=ttl_ms)
        return lease

    def is_human_approved(self, token: str, action: str, args: Dict[str, Any], subject: str, branch: str) -> bool:
        lease = self._load_lease(token)
        return bool(lease and lease.human_approved and lease.expires_at_ms >= now_ms()
                    and lease.action == action and lease.args_hash == content_hash(args)
                    and lease.bound_subject == subject and lease.bound_branch == branch)

    def approve_lease(self, confirm_token: str, approver: str = "user") -> PreviewLease:
        lease = self._load_lease(confirm_token)
        if lease is None or lease.consumed or lease.expires_at_ms < now_ms():
            raise StateDriftError("Unknown or already-consumed preview confirm_token.")
        previous = asdict(lease)
        lease.approve(approver=approver)
        if not self._lease_store(confirm_token).replace_if_equal(f"lease:{confirm_token}", previous, asdict(lease)):
            raise StateDriftError("Preview changed before approval.")
        return lease

    def reject_lease(self, confirm_token: str) -> None:
        lease = self._load_lease(confirm_token)
        if lease is None or not self._lease_store(confirm_token).replace_if_equal(f"lease:{confirm_token}", asdict(lease), None):
            raise StateDriftError("Preview expired, changed or was already consumed.")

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
        lease = self._load_lease(confirm_token)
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
        if not self._lease_store(confirm_token).replace_if_equal(f"lease:{confirm_token}", asdict(lease), None):
            raise StateDriftError("Preview changed before commit.")
        lease.consumed = True
        return lease

    def register_compensation(self, *, action: str, effect: EffectClass, undo_fn: Callable[[], Any], on_rollback: Optional[Callable[[], Any]] = None, subject: str = "", branch: str = "main") -> str:
        hid = f"undo_{secrets.token_hex(8)}"
        with self._undo_lock:
            self._compensations.append(CompensationRecord(handle_id=hid, action=action, effect=effect, undo_fn=undo_fn, on_rollback=on_rollback, subject=subject, branch=branch))
        return hid

    def rollback_handle(self, handle_id: str, *, owner: tuple[str, str] | None = None, soft_holds_only: bool = False) -> bool:
        with self._undo_lock:
            for rec in reversed(self._compensations):
                if rec.handle_id != handle_id:
                    continue
                if (owner is not None and (rec.subject, rec.branch) != owner) or (soft_holds_only and rec.effect != EffectClass.SOFT_HOLD):
                    return False
                if not rec.rolled_back:
                    rec.undo_fn()
                    rec.rolled_back = True
                if rec.on_rollback:
                    rec.on_rollback()
                self._compensations.remove(rec)
                return True
        return False

    def rollback_all_lifo(self, *, owner: tuple[str, str] | None = None, soft_holds_only: bool = False) -> Dict[str, Any]:
        rolled, errors = [], []
        with self._undo_lock:
            for rec in reversed(self._compensations.copy()):
                if owner is not None and (rec.subject, rec.branch) != owner or soft_holds_only and rec.effect != EffectClass.SOFT_HOLD:
                    continue
                try:
                    if self.rollback_handle(rec.handle_id):
                        rolled.append(rec.handle_id)
                except Exception as exc:
                    errors.append({"handle_id": rec.handle_id, "error": str(exc)})
        return {"rolled_back": rolled, "errors": errors}
