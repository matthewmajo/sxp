import type { AgentKernel } from "../kernel.js";
import { canonicalJson } from "../canonical.js";
import { canAccessPolicy, maskPii } from "../privacy.js";
import { SXPError, type Clearance, type DataPolicy } from "../types.js";

export function buildAgUiEvent(type: string, runId: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { type, runId, timestamp: Date.now(), ...extra };
}

export class AGUIBridge {
  readonly kernel: AgentKernel;
  readonly uiClearance: Clearance;

  constructor(kernel: AgentKernel, opts?: { uiClearance?: Clearance }) {
    this.kernel = kernel;
    this.uiClearance = opts?.uiClearance ?? kernel.substrateClearance;
  }

  static buildConfirmCard(action: string, confirmToken: string, impactSummary = ""): Record<string, unknown> {
    return {
      a2ui_version: "0.1",
      component: "ConfirmCard",
      props: { action, confirmToken, impactSummary },
    };
  }

  static buildElicitForm(req: { elicit_id: string; source_id: string; kind: string; prompt: string; input_schema: Record<string, unknown> }): Record<string, unknown> {
    return {
      a2ui_version: "0.1",
      component: "ElicitForm",
      props: { elicitId: req.elicit_id, sourceId: req.source_id, kind: req.kind, prompt: req.prompt, schema: req.input_schema },
    };
  }

  async runCallStream(
    runId: string,
    target: string,
    args: Record<string, unknown>,
    opts?: { threadId?: string; preview?: boolean; confirmToken?: string; argumentPolicy?: DataPolicy }
  ): Promise<Array<Record<string, unknown>>> {
    const run = { threadId: opts?.threadId ?? runId, runId };
    const toolCallId = `call_${crypto.randomUUID()}`;
    const events: Array<Record<string, unknown>> = [
      buildAgUiEvent("RUN_STARTED", runId, run),
      { type: "TOOL_CALL_START", toolCallId, toolCallName: target },
    ];
    const finished = buildAgUiEvent("RUN_FINISHED", runId, run);
    try {
      const policy = opts?.argumentPolicy;
      const projectedArgs = policy && canAccessPolicy(this.uiClearance, policy) ? maskPii(args, new Set(policy.pii_fields)) : {};
      events.push({ type: "TOOL_CALL_ARGS", toolCallId, delta: canonicalJson(projectedArgs) }, { type: "TOOL_CALL_END", toolCallId });
      const res = await this.kernel.call(target, args, { preview: opts?.preview, confirmToken: opts?.confirmToken });
      let interrupt: Record<string, unknown> | undefined;
      if (res.pausedForElicitation && res.elicitation) {
        const req = res.elicitation;
        interrupt = {
          id: req.elicit_id, reason: "elicitation_required", toolCallId,
          responseSchema: req.input_schema, metadata: { a2ui: AGUIBridge.buildElicitForm(req) },
        };
      } else if (res.preview && res.confirmToken && res.handle) {
        if (!canAccessPolicy(this.uiClearance, res.handle.policy) || (policy && !canAccessPolicy(this.uiClearance, policy))) {
          throw new SXPError("PRIVACY_VIOLATION", "UI clearance does not allow this preview.");
        }
        interrupt = {
          id: res.confirmToken, reason: res.pausedForHuman ? "human_approval_required" : "confirmation_required", toolCallId,
          metadata: { a2ui: AGUIBridge.buildConfirmCard(target, res.confirmToken, `Confirm ${target}`) },
        };
      }
      if (interrupt) {
        finished.outcome = { type: "interrupt", interrupts: [interrupt] };
      } else if (res.handle) {
        const handle = res.handle;
        const visible = canAccessPolicy(this.uiClearance, handle.policy);
        const summary = visible ? handle.l0_summary : "[REDACTED]";
        events.push({ type: "TOOL_CALL_RESULT", messageId: `msg_${crypto.randomUUID()}`, toolCallId, content: summary, role: "tool" });
        if (visible) events.push({
          type: "STATE_DELTA",
          delta: [{ op: "add", path: `/refs/${handle.short_id}`, value: { label: handle.label, summary } }],
        });
      }
      events.push(finished);
    } catch (err) {
      events.push(buildAgUiEvent("RUN_ERROR", runId, { ...run, message: "Tool execution failed.", code: err instanceof SXPError ? err.code : "TOOL_EXECUTION_ERROR" }));
    }
    return events;
  }

  static toSse(events: Array<Record<string, unknown>>): string {
    return events.map((ev) => `event: ${String(ev.type)}\ndata: ${JSON.stringify(ev)}\n\n`).join("");
  }
}
