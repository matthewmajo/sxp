import type { AgentKernel } from "../kernel.js";
import { canAccessPolicy } from "../privacy.js";
import type { Clearance } from "../types.js";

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
    opts?: { preview?: boolean; confirmToken?: string }
  ): Promise<Array<Record<string, unknown>>> {
    const events: Array<Record<string, unknown>> = [
      buildAgUiEvent("RUN_STARTED", runId),
      buildAgUiEvent("TOOL_CALL_START", runId, { toolName: target, args }),
    ];
    try {
      const res = await this.kernel.call(target, args, { preview: opts?.preview, confirmToken: opts?.confirmToken });
      if (res.pausedForElicitation && res.elicitation) {
        events.push(buildAgUiEvent("INTERRUPT", runId, {
          reason: "elicitation_required",
          a2ui: AGUIBridge.buildElicitForm(res.elicitation),
        }));
      } else if (res.preview && res.pausedForHuman && res.confirmToken) {
        events.push(buildAgUiEvent("INTERRUPT", runId, {
          reason: "human_approval_required",
          a2ui: AGUIBridge.buildConfirmCard(target, res.confirmToken, `Confirm ${target}`),
        }));
      } else if (res.handle) {
        const h = res.handle;
        const summary = canAccessPolicy(this.uiClearance, h.policy)
          ? h.l0_summary
          : `[REDACTED: exceeds UI clearance (${h.policy.classification})]`;
        events.push(buildAgUiEvent("TOOL_CALL_RESULT", runId, { toolName: target, ref: h.short_id, summary }));
        events.push(buildAgUiEvent("STATE_DELTA", runId, {
          delta: [{ op: "add", path: `/refs/${h.short_id}`, value: { label: h.label, summary } }],
        }));
      }
      events.push(buildAgUiEvent("RUN_FINISHED", runId));
    } catch (err) {
      events.push(buildAgUiEvent("RUN_ERROR", runId, { message: err instanceof Error ? err.message : String(err) }));
    }
    return events;
  }

  static toSse(events: Array<Record<string, unknown>>): string {
    return events.map((ev) => `event: ${String(ev.type)}\ndata: ${JSON.stringify(ev)}\n\n`).join("");
  }
}
