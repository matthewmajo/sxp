"""AG-UI & A2UI Bridge: typed frontend SSE events and safe declarative UI cards."""
from __future__ import annotations
import json
from typing import Any, Dict, List, Optional
from ..privacy import Clearance
from ..types import now_ms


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

    def run_call_stream(self, run_id: str, target: str, args: Dict[str, Any], *, preview: bool = False, confirm_token: Optional[str] = None) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = [
            {"type": "RUN_STARTED", "runId": run_id, "timestamp": now_ms()},
            {"type": "TOOL_CALL_START", "runId": run_id, "toolName": target, "args": args},
        ]
        try:
            res = self.kernel.call(target, args, preview=preview, confirm_token=confirm_token)
            if res.get("paused_for_elicitation"):
                events.append({"type": "INTERRUPT", "runId": run_id, "reason": "elicitation_required", "a2ui": self.build_elicit_form(res["elicitation"])})
            elif res.get("preview") and res.get("paused_for_human"):
                events.append({"type": "INTERRUPT", "runId": run_id, "reason": "human_approval_required", "a2ui": self.build_confirm_card(res["lease"])})
            else:
                h = res["handle"]
                summary = h.l0_summary if self.ui_clearance.can_access(h.policy) else f"[REDACTED: exceeds UI clearance ({h.policy.classification.value})]"
                events.append({"type": "TOOL_CALL_RESULT", "runId": run_id, "toolName": target, "ref": h.short_id, "summary": summary})
                events.append({"type": "STATE_DELTA", "runId": run_id, "delta": [{"op": "add", "path": f"/refs/{h.short_id}", "value": {"label": h.label, "summary": summary}}]})
            events.append({"type": "RUN_FINISHED", "runId": run_id, "timestamp": now_ms()})
        except Exception as exc:
            events.append({"type": "RUN_ERROR", "runId": run_id, "message": exc.to_diagnostic() if hasattr(exc, "to_diagnostic") else str(exc)})
        return events

    @staticmethod
    def to_sse(events: List[Dict[str, Any]]) -> str:
        return "".join(f"event: {ev['type']}\ndata: {json.dumps(ev, separators=(',', ':'))}\n\n" for ev in events)
