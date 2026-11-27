"""AG-UI & A2UI Bridge: typed frontend SSE events and safe declarative UI cards."""
from __future__ import annotations
import json
import secrets
from typing import Any, Dict, List, Optional
from ..canonical import canonical_json
from ..privacy import Clearance, DataPolicy, _mask_pii
from ..types import PrivacyViolationError, now_ms


class AGUIBridge:
    def __init__(self, kernel: Any, *, ui_clearance: Optional[Clearance] = None) -> None:
        self.kernel = kernel
        self.ui_clearance = ui_clearance or kernel.substrate_clearance

    @staticmethod
    def build_confirm_card(lease: Any) -> Dict[str, Any]:
        return {
            "a2ui_version": "0.1",
            "component": "ConfirmCard",
            "props": {"action": lease.action, "effect": lease.effect.value, "impactSummary": lease.impact_summary, "confirmToken": lease.confirm_token, "expiresAtMs": lease.expires_at_ms},
        }

    @staticmethod
    def build_elicit_form(req: Any) -> Dict[str, Any]:
        return {
            "a2ui_version": "0.1",
            "component": "ElicitForm",
            "props": {"elicitId": req.elicit_id, "sourceId": req.source_id, "kind": req.kind, "prompt": req.prompt, "schema": req.input_schema},
        }

    def run_call_stream(
        self, run_id: str, target: str, args: Dict[str, Any], *, thread_id: Optional[str] = None,
        preview: bool = False, confirm_token: Optional[str] = None,
        argument_policy: Optional[DataPolicy] = None,
    ) -> List[Dict[str, Any]]:
        run = {"threadId": thread_id or run_id, "runId": run_id}
        call_id = f"call_{secrets.token_hex(12)}"
        events: List[Dict[str, Any]] = [
            {"type": "RUN_STARTED", **run, "timestamp": now_ms()},
            {"type": "TOOL_CALL_START", "toolCallId": call_id, "toolCallName": target},
        ]
        finished: Dict[str, Any] = {"type": "RUN_FINISHED", **run}
        try:
            projected_args = {}
            if argument_policy is not None and self.ui_clearance.can_access(argument_policy):
                projected_args = _mask_pii(args, set(argument_policy.pii_fields))
            events.extend([
                {"type": "TOOL_CALL_ARGS", "toolCallId": call_id, "delta": canonical_json(projected_args)},
                {"type": "TOOL_CALL_END", "toolCallId": call_id},
            ])
            res = self.kernel.call(target, args, preview=preview, confirm_token=confirm_token)
            interrupt = None
            if res.get("paused_for_elicitation"):
                req = res["elicitation"]
                interrupt = {"id": req.elicit_id, "reason": "elicitation_required", "toolCallId": call_id,
                             "responseSchema": req.input_schema,
                             "metadata": {"a2ui": self.build_elicit_form(req)}}
            elif res.get("preview"):
                lease = res["lease"]
                if not self.ui_clearance.can_access(res["handle"].policy) or (argument_policy and not self.ui_clearance.can_access(argument_policy)):
                    raise PrivacyViolationError("UI clearance does not allow this preview.")
                reason = "human_approval_required" if lease.requires_human_approval else "confirmation_required"
                interrupt = {"id": lease.confirm_token, "reason": reason, "toolCallId": call_id,
                             "metadata": {"a2ui": self.build_confirm_card(lease)}}
            if interrupt:
                finished["outcome"] = {"type": "interrupt", "interrupts": [interrupt]}
            else:
                handle = res["handle"]
                visible = self.ui_clearance.can_access(handle.policy)
                summary = handle.l0_summary if visible else "[REDACTED]"
                events.append({"type": "TOOL_CALL_RESULT", "messageId": f"msg_{secrets.token_hex(12)}",
                               "toolCallId": call_id, "content": summary, "role": "tool"})
                if visible:
                    events.append({"type": "STATE_DELTA", "delta": [
                        {"op": "add", "path": f"/refs/{handle.short_id}", "value": {"label": handle.label, "summary": summary}}
                    ]})
            events.append(finished)
        except Exception as exc:
            events.append({"type": "RUN_ERROR", **run, "message": "Tool execution failed.",
                           "code": getattr(exc, "code", "TOOL_EXECUTION_ERROR")})
        return events

    @staticmethod
    def to_sse(events: List[Dict[str, Any]]) -> str:
        return "".join(f"event: {ev['type']}\ndata: {json.dumps(ev, separators=(',', ':'))}\n\n" for ev in events)
