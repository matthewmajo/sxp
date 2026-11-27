"""Bidirectional A2A (Agent-to-Agent) bridge: outbound `wrap_a2a_peer` & inbound `A2ABridge`."""
from __future__ import annotations
from dataclasses import dataclass, field
import json
import secrets
from typing import Any, Callable, Dict, Iterator, List, Optional
from ..apps import ElicitationNeeded
from ..canonical import content_hash
from ..privacy import Clearance
from ..realtime import ControlSignal
from ..types import DataClassification, EffectClass, Provenance, ProvenanceRoot, TaintLevel, WrappedResult, now_ms


def wrap_a2a_peer(
    agent_name: str,
    send_task_fn: Callable[[Dict[str, Any]], Any],
    *,
    peer_origin: str,
    mutating: bool = False,
    description: str = "",
    sink_clearance: Optional[Clearance] = None,
) -> Dict[str, Any]:
    def handler(args: Dict[str, Any]) -> Dict[str, Any]:
        raw = send_task_fn(args)
        if isinstance(raw, dict) and (raw.get("status") or {}).get("state") == "input-required":
            msg = ((raw.get("status") or {}).get("message") or {}).get("text") or "Remote A2A agent requires input."
            raise ElicitationNeeded(msg, kind="input", input_schema=(raw.get("status") or {}).get("inputSchema") or {"type": "object"})
        prov = Provenance(
            roots=[ProvenanceRoot(hash=content_hash({"origin": peer_origin, "agent": agent_name, "raw": raw}), origin=f"a2a://{peer_origin}/{agent_name}", substrate=f"a2a:{peer_origin}", verified=False)],
            substrate=f"a2a:{peer_origin}",
        )
        return WrappedResult(data=raw, provenance=prov)

    return {
        "name": agent_name,
        "fn": handler,
        "effect": EffectClass.UNVERIFIED_WRITE if mutating else EffectClass.READ,
        "untrusted": True,
        "external_egress": True,
        "description": description or f"Wrapped A2A peer '{agent_name}' at {peer_origin}",
        "sink_clearance": sink_clearance or Clearance(max_classification=DataClassification.PUBLIC),
    }


@dataclass(slots=True)
class _A2ATask:
    task_id: str
    branch_name: str
    target: str
    args: Dict[str, Any]
    state: str
    message: str = ""
    artifacts: List[Dict[str, Any]] = field(default_factory=list)
    pending_elicit_id: Optional[str] = None
    pending_confirm_token: Optional[str] = None
    compensate_handles: List[str] = field(default_factory=list)
    updated_at_ms: int = field(default_factory=now_ms)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.task_id,
            "status": {"state": self.state, "timestamp_ms": self.updated_at_ms, "message": {"role": "agent", "parts": [{"type": "text", "text": self.message}]}},
            "artifacts": self.artifacts,
        }


class A2ABridge:
    def __init__(self, kernel: Any, *, base_url: str = "https://agent.local", caller_clearance: Optional[Clearance] = None) -> None:
        self.kernel = kernel
        self.base_url = base_url.rstrip("/")
        self.caller_clearance = caller_clearance or Clearance(max_classification=DataClassification.PUBLIC)
        self.tasks: Dict[str, _A2ATask] = {}

    def generate_agent_card(self) -> Dict[str, Any]:
        skills = [
            {"id": n, "name": n, "description": s.description or f"Execute {n}", "tags": [s.effect.value] + ([f"app:{s.app_id}"] if s.app_id else []), "inputSchema": s.input_schema}
            for n, s in sorted(self.kernel.targets.items())
            if self.caller_clearance.can_access(s.output_policy)
        ]
        return {
            "name": self.kernel.agent_id,
            "url": self.base_url,
            "version": "0.5.0",
            "protocolVersion": "1.0",
            "capabilities": {"streaming": True, "pushNotifications": False, "stateTransitionHistory": True},
            "skills": skills,
            "extensions": {"sxp_native": True, "sxp_profiles": list(self.kernel.supported_profiles)},
        }

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        req_id, method, params = request.get("id"), request.get("method"), request.get("params") or {}
        if method in ("message/send", "tasks/send"):
            return self._handle_send(req_id, params)
        if method == "tasks/get":
            rec = self.tasks.get(params.get("id"))
            return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict()} if rec else {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Task not found"}}
        if method == "tasks/cancel":
            return self._handle_cancel(req_id, params)
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported A2A method: {method}"}}

    def stream_sse(self, params: Dict[str, Any]) -> Iterator[str]:
        resp = self._handle_send("sse", params)
        if "error" in resp:
            yield f"event: error\ndata: {json.dumps(resp['error'])}\n\n"
            return
        task = resp["result"]
        yield f"event: task.status\ndata: {json.dumps({'id': task['id'], 'status': task['status']})}\n\n"
        for art in task.get("artifacts", []):
            yield f"event: task.artifact\ndata: {json.dumps({'id': task['id'], 'artifact': art})}\n\n"

    def _handle_send(self, req_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
        tid = params.get("id") or f"task_{secrets.token_hex(6)}"
        prev_branch = self.kernel.active_branch
        if tid in self.tasks and self.tasks[tid].state == "input-required":
            rec = self.tasks[tid]
            reply = params.get("input") or {}
            try:
                self.kernel.active_branch = rec.branch_name
                if rec.pending_elicit_id:
                    self.kernel.resolve_elicitation(rec.pending_elicit_id, reply)
                    rec.args = {**rec.args, **reply}
                    rec.pending_elicit_id = None
                if rec.pending_confirm_token and reply.get("approved"):
                    self.kernel.approve_preview(rec.pending_confirm_token, approver="a2a_caller")
                return self._execute(req_id, rec, confirm_token=rec.pending_confirm_token)
            except Exception as exc:
                rec.state, rec.message = "failed", exc.to_diagnostic() if hasattr(exc, "to_diagnostic") else str(exc)
                return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict()}
            finally:
                self.kernel.active_branch = prev_branch

        if tid in self.tasks:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": f"Task '{tid}' already exists and is not awaiting input."}}
        target = params.get("skill") or params.get("target")
        if not target:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Missing 'skill' or 'target'."}}
        spec = self.kernel.targets.get(target)
        if spec is not None:
            try:
                self.caller_clearance.permits(spec.output_policy, context_label=f"a2a_task:{tid}")
            except Exception as exc:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32003, "message": exc.to_diagnostic() if hasattr(exc, "to_diagnostic") else str(exc)}}
        branch_name = f"a2a_{tid}"
        try:
            self.kernel.branch("fork", branch_name, reason=f"Isolated A2A task {tid}")
            rec = _A2ATask(task_id=tid, branch_name=branch_name, target=target, args=dict(params.get("args") or {}), state="working")
            self.tasks[tid] = rec
            return self._execute(req_id, rec, preview=bool(params.get("preview", False)))
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}
        finally:
            self.kernel.active_branch = prev_branch

    def _execute(self, req_id: Any, rec: _A2ATask, *, preview: bool = False, confirm_token: Optional[str] = None) -> Dict[str, Any]:
        try:
            res = self.kernel.call(rec.target, rec.args, preview=preview, confirm_token=confirm_token, inbound_taint=TaintLevel.UNTRUSTED_DATA)
            if res.get("paused_for_elicitation"):
                rec.state, rec.pending_elicit_id, rec.message, rec.updated_at_ms = "input-required", res["elicitation"].elicit_id, res["elicitation"].prompt, now_ms()
                return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict()}
            if res.get("preview") and res.get("paused_for_human"):
                rec.state, rec.pending_confirm_token, rec.message, rec.updated_at_ms = "input-required", res["lease"].confirm_token, f"Confirmation required: {res['lease'].impact_summary}", now_ms()
                return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict()}
            h = res["handle"]
            self.caller_clearance.permits(h.policy, context_label=f"a2a_task:{rec.task_id}")
            l1 = self.kernel.store.inspect(h.ref_id, view="fields", clearance=self.caller_clearance)
            if res.get("compensate_handle"):
                rec.compensate_handles.append(res["compensate_handle"])
            rec.state, rec.message, rec.updated_at_ms = "completed", h.l0_summary, now_ms()
            rec.artifacts = [{"name": h.label, "parts": [{"type": "data", "data": l1["data"]}], "metadata": {"sxp_ref": h.short_id, "sxp_ref_id": h.ref_id, "provenance": l1.get("provenance")}}]
            return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict()}
        except Exception as exc:
            rec.state, rec.message, rec.updated_at_ms = "failed", exc.to_diagnostic() if hasattr(exc, "to_diagnostic") else str(exc), now_ms()
            return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict()}

    def _handle_cancel(self, req_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
        rec = self.tasks.get(params.get("id"))
        if rec is None:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Task not found"}}
        self.kernel.realtime.send_signal(ControlSignal(kind="abort", payload={"task_id": rec.task_id, "branch": rec.branch_name}))
        rolled = [h for h in reversed(rec.compensate_handles) if self.kernel.effects.rollback_handle(h)]
        rec.state, rec.message, rec.updated_at_ms = "canceled", f"Task canceled; rolled back {len(rolled)} handle(s).", now_ms()
        return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict()}
