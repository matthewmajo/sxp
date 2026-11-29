"""Bidirectional A2A (Agent-to-Agent) bridge: outbound `wrap_a2a_peer` & inbound `A2ABridge`."""
from __future__ import annotations
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import secrets
import threading
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
from .. import __version__
from ..apps import ElicitationNeeded
from ..canonical import content_hash
from ..privacy import Clearance
from ..types import DataClassification, EffectClass, Provenance, ProvenanceRoot, WrappedResult, now_ms


def wrap_a2a_peer(
    agent_name: str,
    send_task_fn: Callable[[Dict[str, Any]], Any],
    *,
    peer_origin: str,
    mutating: bool = False,
    description: str = "",
    sink_clearance: Optional[Clearance] = None,
) -> Dict[str, Any]:
    def handler(args: Dict[str, Any]) -> WrappedResult:
        raw = send_task_fn(args)
        if isinstance(raw, dict):
            task = raw.get("task", raw)
            status = task.get("status") or {}
            if status.get("state") in ("input-required", "TASK_STATE_INPUT_REQUIRED"):
                message = status.get("message") or {}
                text = "\n".join(part["text"] for part in message.get("parts", []) if isinstance(part.get("text"), str))
                raise ElicitationNeeded(text or message.get("text") or "Remote A2A agent requires input.", kind="input", input_schema=status.get("inputSchema") or {"type": "object"})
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
    context_id: str
    target: str
    args: Dict[str, Any]
    state: str
    preview_writes: bool = False
    message: str = ""
    artifacts: List[Dict[str, Any]] = field(default_factory=list)
    pending_elicit_id: Optional[str] = None
    pending_confirm_token: Optional[str] = None
    compensate_handles: List[str] = field(default_factory=list)
    updated_at_ms: int = field(default_factory=now_ms)

    def to_dict(self, kernel: Any, clearance: Clearance, *, v1: bool = False) -> Dict[str, Any]:
        message = {
            "messageId": f"{self.task_id}-{self.updated_at_ms}", "contextId": self.context_id,
            "taskId": self.task_id, "role": "ROLE_AGENT" if v1 else "agent",
            "parts": [{"text": self.message} if v1 else {"kind": "text", "text": self.message}],
        }
        result = {
            "id": self.task_id, "contextId": self.context_id,
            "status": {
                "state": f"TASK_STATE_{self.state.upper().replace('-', '_')}" if v1 else self.state,
                "timestamp": datetime.fromtimestamp(self.updated_at_ms / 1000, timezone.utc).isoformat().replace("+00:00", "Z"),
                "message": message,
            },
            "artifacts": deepcopy(self.artifacts),
        }
        for item in result["artifacts"][:]:
            rid = item["metadata"]["sxp_ref_id"]
            handle = kernel.store.get_handle(rid)
            if handle is None or handle.is_expired() or not clearance.can_access(handle.policy):
                result["artifacts"].remove(item)
                continue
            item["parts"] = [{"data": kernel.store.inspect(rid, view="fields", clearance=clearance)["data"]}]
            if self.state == "completed":
                message["parts"][0]["text"] = handle.l0_summary
        if not v1:
            result["kind"] = "task"
            message["kind"] = "message"
            result["artifacts"] = [
                {**item, "parts": [{"kind": "data", **part} for part in item["parts"]]} for item in result["artifacts"]
            ]
        return result


class A2ABridge:
    def __init__(
        self, kernel: Any, *, base_url: str = "https://agent.local",
        caller_clearance: Optional[Clearance] = None, trusted_input: bool = False,
        max_tasks: int = 4096, retention_ms: int = 3_600_000,
    ) -> None:
        if max_tasks < 1 or retention_ms < 1:
            raise ValueError("Task capacity and retention must be positive.")
        self.max_tasks = max_tasks
        self.retention_ms = retention_ms
        self._lock = threading.RLock()
        self.kernel = kernel
        self.base_url = base_url.rstrip("/")
        self.caller_clearance = caller_clearance or Clearance(max_classification=DataClassification.PUBLIC)
        self.trusted_input = trusted_input
        self.tasks: Dict[str, _A2ATask] = {}
        self._messages: Dict[str, Tuple[str, Optional[str]]] = {}
        self._namespace = secrets.token_hex(12)

    def _prune_tasks(self) -> None:
        cutoff = now_ms() - self.retention_ms
        expired = {tid for tid, task in self.tasks.items() if task.state != "working" and task.updated_at_ms <= cutoff}
        if expired:
            for tid in expired:
                del self.tasks[tid]
            self._messages = {mid: entry for mid, entry in self._messages.items() if entry[1] not in expired}

    def generate_agent_card(self, *, protocol_version: str = "1.0") -> Dict[str, Any]:
        skills = [
            {"id": n, "name": n, "description": s.description or f"Execute {n}", "tags": [s.effect.value]}
            for n, s in sorted(self.kernel.targets.items())
            if self.kernel.metadata_visible_to(s, self.caller_clearance)
        ]
        card = {
            "name": self.kernel.agent_id, "description": f"Run registered tools on {self.kernel.agent_id}.",
            "version": __version__, "capabilities": {"streaming": False, "pushNotifications": False},
            "defaultInputModes": ["text/plain", "application/json"],
            "defaultOutputModes": ["application/json"], "skills": skills,
        }
        if protocol_version in ("0.3", "0.3.0"):
            return {**card, "url": self.base_url, "protocolVersion": "0.3.0", "preferredTransport": "JSONRPC"}
        if protocol_version != "1.0":
            raise ValueError("Supported A2A versions are 1.0 and 0.3.")
        return {**card, "supportedInterfaces": [
            {"url": self.base_url, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
            {"url": self.base_url, "protocolBinding": "JSONRPC", "protocolVersion": "0.3"},
        ]}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def _message_params(self, params: Dict[str, Any], *, v1: bool) -> Dict[str, Any]:
        message = params.get("message")
        if not isinstance(message, dict) or message.get("role") not in (("ROLE_USER",) if v1 else ("user",)):
            raise ValueError("A user message is required.")
        message_id = message.get("messageId")
        parts = message.get("parts")
        if not isinstance(message_id, str) or not message_id or not isinstance(parts, list) or not parts:
            raise ValueError("A messageId and at least one part are required.")
        args: Dict[str, Any] = {}
        text = []
        metadata = message.get("metadata") or {}
        if not isinstance(metadata, dict):
            raise ValueError("Message metadata must be an object.")
        target = metadata.get("sxp.skill")
        for part in parts:
            if not isinstance(part, dict):
                raise ValueError("Invalid message part.")
            if isinstance(part.get("text"), str) and "data" not in part:
                text.append(part["text"])
            elif isinstance(part.get("data"), dict) and "text" not in part:
                data = part["data"]
                if isinstance(data.get("skill"), str) and isinstance(data.get("args"), dict):
                    if target is not None and target != data["skill"]:
                        raise ValueError("Message contains conflicting skill IDs.")
                    target = data["skill"]
                    data = data["args"]
                args.update(data)
            else:
                raise ValueError("SXP accepts text parts and object-valued data parts.")
        if text:
            args.setdefault("text", "\n".join(text))
        context = message.get("contextId")
        tid = message.get("taskId")
        if any(key is not None and (not isinstance(key, str) or not key) for key in (tid, context, target)):
            raise ValueError("Task, context and skill IDs must be nonempty strings.")
        return {"id": tid, "context": context, "skill": target, "args": args, "input": args,
                "preview": metadata.get("sxp.preview") is True, "message_id": message_id}

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._prune_tasks()
            return self._dispatch(request)

    def _dispatch(self, request: Dict[str, Any]) -> Dict[str, Any]:
        req_id, method, params = request.get("id"), request.get("method"), request.get("params") or {}
        if not isinstance(params, dict):
            return self._error(req_id, -32602, "Parameters must be an object.")
        if method in ("SendMessage", "message/send", "tasks/send"):
            v1 = method == "SendMessage"
            if v1 or "message" in params:
                return self._send_message(req_id, params, v1=v1)
            return self._handle_send(req_id, params)
        if method in ("GetTask", "tasks/get"):
            if not isinstance(params.get("id"), str):
                return self._error(req_id, -32602, "Task ID must be a string.")
            rec = self.tasks.get(params.get("id"))
            return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict(self.kernel, self.caller_clearance, v1=method == "GetTask")} if rec else self._error(req_id, -32001, "Task not found")
        if method in ("CancelTask", "tasks/cancel"):
            return self._handle_cancel(req_id, params, v1=method == "CancelTask")
        return self._error(req_id, -32601, f"Unsupported A2A method: {method}")

    def _send_message(self, req_id: Any, params: Dict[str, Any], *, v1: bool) -> Dict[str, Any]:
        try:
            parsed = self._message_params(params, v1=v1)
            fingerprint = content_hash([v1, params])
        except (TypeError, ValueError) as exc:
            return self._error(req_id, -32602, str(exc))
        message_id = parsed["message_id"]
        if message_id not in self._messages and len(self._messages) >= 4 * self.max_tasks:
            return self._error(req_id, -32000, "Message retention capacity reached.")
        reservation = (fingerprint, None)
        entry = self._messages.setdefault(message_id, reservation)
        if entry is not reservation:
            if entry[0] != fingerprint:
                return self._error(req_id, -32602, "Message ID was reused with different content.")
            if entry[1] is None:
                return self._error(req_id, -32002, "Message is currently being processed.")
            task = self.tasks[entry[1]]
        else:
            try:
                response = self._handle_send(req_id, parsed)
                if "error" in response:
                    return response
                task = self.tasks[response["result"]["id"]]
                self._messages[message_id] = (fingerprint, task.task_id)
            finally:
                if self._messages.get(message_id) is reservation:
                    del self._messages[message_id]
        result = {"task": task.to_dict(self.kernel, self.caller_clearance, v1=True)} if v1 else task.to_dict(self.kernel, self.caller_clearance)
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def approve_task(self, task_id: str) -> None:
        """Approve a task at the application edge after human authorization."""
        with self._lock:
            self._prune_tasks()
            task = self.tasks[task_id]
            if task.state != "input-required" or task.pending_confirm_token is None:
                raise ValueError("Task is not awaiting approval.")
            self.kernel.approve_preview(task.pending_confirm_token)

    def stream_sse(self, params: Dict[str, Any]) -> Iterator[str]:
        with self._lock:
            self._prune_tasks()
            resp = self._handle_send("sse", params)
        if "error" in resp:
            yield f"event: error\ndata: {json.dumps(resp['error'])}\n\n"
            return
        task = resp["result"]
        yield f"event: task.status\ndata: {json.dumps({'id': task['id'], 'status': task['status']})}\n\n"
        for art in task.get("artifacts", []):
            yield f"event: task.artifact\ndata: {json.dumps({'id': task['id'], 'artifact': art})}\n\n"

    def _handle_send(self, req_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
        tid = params.get("id") or f"task_{secrets.token_hex(16)}"
        if not isinstance(tid, str):
            return self._error(req_id, -32602, "Task ID must be a string.")
        rec = self.tasks.get(tid)
        if rec is not None:
            if params.get("context") not in (None, rec.context_id):
                return self._error(req_id, -32001, "Task not found in this context")
            if rec.state != "input-required":
                return self._error(req_id, -32002, "Task is not awaiting input.")
            reply = params.get("input") or {}
            if not isinstance(reply, dict):
                return self._error(req_id, -32602, "Task input must be an object.")
            if rec.pending_confirm_token:
                return self._execute(req_id, rec, confirm_token=rec.pending_confirm_token)
            if rec.pending_elicit_id:
                try:
                    resolved = self.kernel.resolve_elicitation(rec.pending_elicit_id, reply, _publish=False)
                except Exception:
                    return self._error(req_id, -32602, "Invalid elicitation response.")
                rec.args = {**rec.args, **resolved["request"].response}
                rec.pending_elicit_id = None
            return self._execute(req_id, rec)
        if "message_id" in params and params.get("id") is not None:
            return self._error(req_id, -32001, "Task not found")
        target = params.get("skill") or params.get("target")
        if target is None and "message_id" in params:
            skills = self.generate_agent_card()["skills"]
            if len(skills) != 1:
                return self._error(req_id, -32602, "Select a skill using message.metadata['sxp.skill'].")
            target = skills[0]["id"]
        args = params.get("args") or {}
        if not isinstance(target, str) or not isinstance(args, dict):
            return self._error(req_id, -32602, "A skill and object-valued arguments are required.")
        spec = self.kernel.targets.get(target)
        if spec is None or not self.caller_clearance.can_access(spec.output_policy):
            return self._error(req_id, -32003, "Skill is unavailable at this clearance.")
        if len(self.tasks) >= self.max_tasks:
            return self._error(req_id, -32000, "Task retention capacity reached.")
        rec = _A2ATask(tid, params.get("context") or f"ctx_{secrets.token_hex(16)}", target, deepcopy(args), "working", preview_writes="message_id" in params)
        self.tasks[tid] = rec
        return self._execute(req_id, rec, preview=params.get("preview") is True)

    def _execute(self, req_id: Any, rec: _A2ATask, *, preview: bool = False, confirm_token: Optional[str] = None) -> Dict[str, Any]:
        rec.state = "working"
        try:
            parent = self.kernel._branch_capabilities[self.kernel.active_branch]
            clearance = parent.clearance.intersect(self.caller_clearance)
            cap = parent.attenuate(subject=parent.subject, clearance=clearance)
            if not self.trusted_input or self.kernel.dag.branch_taint.get(self.kernel.active_branch):
                cap = cap.shed_for_taint()
            effect = self.kernel.targets[rec.target].effect
            if rec.preview_writes and effect != EffectClass.READ and confirm_token is None:
                cap.permits(rec.target, effect)
                preview = True
            res = self.kernel._call_inbound(
                "a2a", f"{self._namespace}_{rec.task_id}", rec.target, rec.args,
                preview=preview, confirm_token=confirm_token, capability=cap,
            )
            if res.get("paused_for_elicitation"):
                rec.pending_confirm_token = None
                rec.state, rec.pending_elicit_id, rec.message = "input-required", res["elicitation"].elicit_id, res["elicitation"].prompt
            elif res.get("preview"):
                lease = res["lease"]
                rec.state, rec.pending_confirm_token = "input-required", lease.confirm_token
                rec.message = "Awaiting human approval." if lease.requires_human_approval else "Awaiting commit."
            else:
                handle = res["handle"]
                if res.get("compensate_handle"):
                    rec.compensate_handles.append(res["compensate_handle"])
                rec.state, rec.message = "completed", "Completed."
                rec.pending_confirm_token = None
                rec.artifacts = [{
                    "artifactId": f"{rec.task_id}-result", "name": handle.label, "parts": [],
                    "metadata": {"sxp_ref": handle.short_id, "sxp_ref_id": handle.ref_id, "provenance": handle.provenance.to_dict() if handle.provenance else None},
                }]
        except Exception as exc:
            waiting = getattr(exc, "code", "") == "HUMAN_APPROVAL_REQUIRED"
            rec.state, rec.message = ("input-required", "Awaiting human approval.") if waiting else ("failed", "Skill execution failed.")
        if rec.state in ("completed", "failed"):
            rec.args.clear()
        rec.updated_at_ms = now_ms()
        return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict(self.kernel, self.caller_clearance)}

    def _handle_cancel(self, req_id: Any, params: Dict[str, Any], *, v1: bool = False) -> Dict[str, Any]:
        if not isinstance(params.get("id"), str):
            return self._error(req_id, -32602, "Task ID must be a string.")
        rec = self.tasks.get(params.get("id"))
        if rec is None:
            return self._error(req_id, -32001, "Task not found")
        if v1 and rec.state not in ("input-required", "working"):
            return self._error(req_id, -32002, "Task cannot be canceled")
        rolled = [handle for handle in reversed(rec.compensate_handles) if self.kernel.effects.rollback_handle(handle)]
        rec.args.clear()
        rec.state, rec.message, rec.updated_at_ms = "canceled", f"Task canceled; rolled back {len(rolled)} handle(s).", now_ms()
        return {"jsonrpc": "2.0", "id": req_id, "result": rec.to_dict(self.kernel, self.caller_clearance, v1=v1)}
