/** Route a host's registered tool calls through the existing SXP kernel. */
import type { AppActionConfig, AppConnector } from "../apps.js";
import type { AgentKernel, CallResult, TargetConfig } from "../kernel.js";
import { ResultProjection } from "../policy.js";
import { SXPError, type DataPolicy, type ElicitationRequest, type RefHandle } from "../types.js";

export type ToolHostOutcome =
  | { kind: "result"; data: unknown; refId: string }
  | { kind: "approval_required"; preview: CallResult }
  | { kind: "input_required"; elicitation: ElicitationRequest };

export class ToolHostAdapter {
  private readonly registered = new Map<string, TargetConfig>();

  constructor(readonly kernel: AgentKernel) {}

  /** Set result and approval policies on the supplied connectors, then register them. */
  async attach(apps: readonly AppConnector[], opts?: {
    resultProjections?: Record<string, ResultProjection>;
  }): Promise<void> {
    const projections = new Map(Object.entries(opts?.resultProjections ?? {}));
    const appIds = new Set<string>();
    const tools = new Map<string, AppActionConfig>();
    for (const app of apps) {
      if (appIds.has(app.appId) || this.kernel.apps.has(app.appId)) {
        throw new TypeError(`App '${app.appId}' is already registered.`);
      }
      appIds.add(app.appId);
      for (const action of app.actions.values()) {
        const target = `${app.appId}.${action.name}`;
        if (tools.has(target) || this.kernel.targets.has(target)) {
          throw new TypeError(`Tool '${target}' is already registered.`);
        }
        tools.set(target, action);
      }
    }
    for (const [target, projection] of projections) {
      const action = tools.get(target);
      if (!action) throw new TypeError("Result projections must name tools being attached.");
      if (!(projection instanceof ResultProjection)) throw new TypeError("Expected a compiled ResultProjection.");
      if (action.resultProjection && action.resultProjection !== projection) {
        throw new TypeError("This tool already has a result projection.");
      }
    }
    for (const [name, action] of tools) {
      if ((action.effect ?? "read") !== "read" && (projections.has(name) || action.resultProjection)) {
        throw new TypeError("Result projections require a read tool.");
      }
    }

    for (const app of apps) {
      for (const action of app.actions.values()) {
        const target = `${app.appId}.${action.name}`;
        action.resultProjection = projections.get(target) ?? action.resultProjection;
        if ((action.effect ?? "read") !== "read") {
          action.previewRequiresEffect = true;
          action.requiresHumanApproval = true;
        }
      }
      await this.kernel.connectApp(app);
      for (const action of app.actions.values()) {
        const target = `${app.appId}.${action.name}`;
        this.registered.set(target, this.kernel.targets.get(target)!);
      }
    }
  }

  private tool(target: string): TargetConfig | undefined {
    const spec = this.registered.get(target);
    return this.kernel.targets.get(target) === spec ? spec : undefined;
  }

  /** Report targets currently registered through this adapter. */
  coverage(targets: readonly string[]): Record<string, boolean> {
    return Object.fromEntries(targets.map((target) => [target, this.tool(target) !== undefined]));
  }

  /** Read a tool result or ask the host to present a write for approval. */
  async invoke(target: string, args: Record<string, unknown>, opts?: { scope?: string }): Promise<ToolHostOutcome> {
    const spec = this.tool(target);
    if (!spec) throw new SXPError("UNKNOWN_TOOL", "Tool is outside this host adapter.");
    const branch = this.kernel.activeBranch;
    const result = await this.kernel.call(target, args, { scope: opts?.scope, preview: (spec.effect ?? "read") !== "read" });
    if (this.kernel.activeBranch !== branch) {
      throw new SXPError("STATE_DRIFT", "Active branch changed during the host tool call.");
    }
    if (result.preview) return { kind: "approval_required", preview: result };
    if (result.elicitation) return { kind: "input_required", elicitation: result.elicitation };
    const inspected = await this.kernel.inspect(result.handle!.ref_id, "raw");
    if (this.kernel.activeBranch !== branch) {
      throw new SXPError("STATE_DRIFT", "Active branch changed during the host tool call.");
    }
    return { kind: "result", data: inspected.data, refId: result.handle!.ref_id };
  }

  /** Store a result returned by a provider as untrusted data for host inspection. */
  ingestResult(data: unknown, opts?: { policy?: DataPolicy }): Promise<RefHandle> {
    return this.kernel.store.put(data, {
      label: "provider_result", taint: "untrusted_data",
      policy: opts?.policy ?? { classification: "internal", ephemeral: true },
    });
  }
}
