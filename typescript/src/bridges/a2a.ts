import { ElicitationNeeded } from "../apps.js";
import type { AgentKernel, TargetConfig } from "../kernel.js";
import { checkClearance } from "../privacy.js";
import type { Clearance } from "../types.js";

export function generateA2AAgentCard(kernel: AgentKernel, baseUrl = "https://agent.local", clearance?: Clearance): Record<string, unknown> {
  const c: Clearance = clearance ?? { max_classification: "public", allowed_residencies: ["*"], allowed_purposes: ["*"] };
  return {
    name: kernel.agentId,
    url: baseUrl.replace(/\/$/, ""),
    version: "0.6.0",
    protocolVersion: "1.0",
    capabilities: { streaming: true, pushNotifications: false, stateTransitionHistory: true },
    skills: kernel.listPublicTools(c).map((t) => ({ id: t.name, name: t.name, description: t.description, inputSchema: t.inputSchema })),
    extensions: { sxp_native: true, sxp_profiles: [...kernel.supportedProfiles] },
  };
}

export function wrapA2APeer(
  agentName: string,
  sendTaskFn: (args: Record<string, unknown>) => unknown | Promise<unknown>,
  opts: {
    peerOrigin: string;
    mutating?: boolean;
    description?: string;
    sinkClearance?: Clearance;
  }
): TargetConfig {
  return {
    name: agentName,
    effect: opts.mutating ? "unverified_write" : "read",
    untrusted: true,
    externalEgress: true,
    description: opts.description ?? `Wrapped A2A peer '${agentName}' at ${opts.peerOrigin}`,
    sinkClearance: opts.sinkClearance ?? { max_classification: "public", allowed_residencies: ["*"], allowed_purposes: ["*"] },
    fn: async (args) => {
      const raw = await sendTaskFn(args);
      if (raw !== null && typeof raw === "object") {
        const status = (raw as Record<string, unknown>).status as Record<string, unknown> | undefined;
        if (status?.state === "input-required") {
          const msg = ((status.message as Record<string, unknown> | undefined)?.text as string | undefined) ?? "Remote A2A agent requires input.";
          throw new ElicitationNeeded(msg, {
            kind: "input",
            inputSchema: (status.inputSchema as Record<string, unknown> | undefined) ?? { type: "object" },
          });
        }
      }
      return raw;
    },
  };
}

interface A2ATaskRecord {
  taskId: string;
  branchName: string;
  target: string;
  args: Record<string, unknown>;
  state: "working" | "input-required" | "completed" | "failed" | "canceled";
  message: string;
  artifacts: Array<Record<string, unknown>>;
  pendingElicitId?: string;
  pendingConfirmToken?: string;
  compensateHandles: string[];
  updatedAtMs: number;
}

function taskToDict(rec: A2ATaskRecord): Record<string, unknown> {
  return {
    id: rec.taskId,
    status: {
      state: rec.state,
      timestamp_ms: rec.updatedAtMs,
      message: { role: "agent", parts: [{ type: "text", text: rec.message }] },
    },
    artifacts: rec.artifacts,
  };
}

export class A2ABridge {
  readonly kernel: AgentKernel;
  readonly baseUrl: string;
  readonly callerClearance: Clearance;
  readonly tasks = new Map<string, A2ATaskRecord>();

  constructor(kernel: AgentKernel, opts?: { baseUrl?: string; callerClearance?: Clearance }) {
    this.kernel = kernel;
    this.baseUrl = (opts?.baseUrl ?? "https://agent.local").replace(/\/$/, "");
    this.callerClearance = opts?.callerClearance ?? { max_classification: "public", allowed_residencies: ["*"], allowed_purposes: ["*"] };
  }

  generateAgentCard(): Record<string, unknown> {
    return generateA2AAgentCard(this.kernel, this.baseUrl, this.callerClearance);
  }

  async handleJsonRpc(request: { id?: unknown; method: string; params?: Record<string, unknown> }): Promise<Record<string, unknown>> {
    const reqId = request.id;
    const method = request.method;
    const params = request.params ?? {};
    if (method === "message/send" || method === "tasks/send") {
      return this.handleSend(reqId, params);
    }
    if (method === "tasks/get") {
      const rec = this.tasks.get(String(params.id ?? ""));
      return rec
        ? { jsonrpc: "2.0", id: reqId, result: taskToDict(rec) }
        : { jsonrpc: "2.0", id: reqId, error: { code: -32001, message: "Task not found" } };
    }
    if (method === "tasks/cancel") {
      const rec = this.tasks.get(String(params.id ?? ""));
      if (!rec) return { jsonrpc: "2.0", id: reqId, error: { code: -32001, message: "Task not found" } };
      let rolled = 0;
      for (const hid of [...rec.compensateHandles].reverse()) {
        if (this.kernel.rollbackHandle(hid)) rolled += 1;
      }
      rec.state = "canceled";
      rec.message = `Task canceled; rolled back ${rolled} handle(s).`;
      rec.updatedAtMs = Date.now();
      return { jsonrpc: "2.0", id: reqId, result: taskToDict(rec) };
    }
    return { jsonrpc: "2.0", id: reqId, error: { code: -32601, message: `Unsupported A2A method: ${method}` } };
  }

  async streamSse(params: Record<string, unknown>): Promise<string[]> {
    const resp = await this.handleSend("sse", params);
    if (resp.error) return [`event: error\ndata: ${JSON.stringify(resp.error)}\n\n`];
    const task = resp.result as Record<string, unknown>;
    const chunks = [`event: task.status\ndata: ${JSON.stringify({ id: task.id, status: task.status })}\n\n`];
    for (const art of (task.artifacts as Array<Record<string, unknown>> | undefined) ?? []) {
      chunks.push(`event: task.artifact\ndata: ${JSON.stringify({ id: task.id, artifact: art })}\n\n`);
    }
    return chunks;
  }

  private async handleSend(reqId: unknown, params: Record<string, unknown>): Promise<Record<string, unknown>> {
    const tid = String(params.id ?? `task_${Math.random().toString(16).slice(2, 14)}`);
    const prevBranch = this.kernel.activeBranch;
    const existing = this.tasks.get(tid);
    if (existing && existing.state === "input-required") {
      const reply = (params.input as Record<string, unknown> | undefined) ?? {};
      try {
        this.kernel.activeBranch = existing.branchName;
        if (existing.pendingElicitId) {
          await this.kernel.resolveElicitation(existing.pendingElicitId, reply);
          existing.args = { ...existing.args, ...reply };
          existing.pendingElicitId = undefined;
        }
        if (existing.pendingConfirmToken && reply.approved) {
          this.kernel.approvePreview(existing.pendingConfirmToken);
        }
        return await this.executeTask(reqId, existing, { confirmToken: existing.pendingConfirmToken });
      } catch (err) {
        existing.state = "failed";
        existing.message = err instanceof Error ? err.message : String(err);
        return { jsonrpc: "2.0", id: reqId, result: taskToDict(existing) };
      } finally {
        this.kernel.activeBranch = prevBranch;
      }
    }
    if (existing) {
      return { jsonrpc: "2.0", id: reqId, error: { code: -32002, message: `Task '${tid}' already exists and is not awaiting input.` } };
    }
    const target = String(params.skill ?? params.target ?? "");
    if (!target) return { jsonrpc: "2.0", id: reqId, error: { code: -32602, message: "Missing 'skill' or 'target'." } };
    const spec = this.kernel.targets.get(target);
    if (spec) {
      try {
        checkClearance(this.callerClearance, spec.outputPolicy ?? { classification: "internal" }, `a2a_task:${tid}`);
      } catch (err) {
        return { jsonrpc: "2.0", id: reqId, error: { code: -32003, message: err instanceof Error ? err.message : String(err) } };
      }
    }
    const branchName = `a2a_${tid}`;
    try {
      this.kernel.branch("fork", branchName, `Isolated A2A task ${tid}`);
      const rec: A2ATaskRecord = {
        taskId: tid,
        branchName,
        target,
        args: { ...((params.args as Record<string, unknown> | undefined) ?? {}) },
        state: "working",
        message: "",
        artifacts: [],
        compensateHandles: [],
        updatedAtMs: Date.now(),
      };
      this.tasks.set(tid, rec);
      return await this.executeTask(reqId, rec, { preview: Boolean(params.preview) });
    } catch (err) {
      return { jsonrpc: "2.0", id: reqId, error: { code: -32000, message: err instanceof Error ? err.message : String(err) } };
    } finally {
      this.kernel.activeBranch = prevBranch;
    }
  }

  private async executeTask(
    reqId: unknown,
    rec: A2ATaskRecord,
    opts?: { preview?: boolean; confirmToken?: string }
  ): Promise<Record<string, unknown>> {
    try {
      const res = await this.kernel.call(rec.target, rec.args, {
        preview: opts?.preview,
        confirmToken: opts?.confirmToken,
        inboundTaint: "untrusted_data",
      });
      if (res.pausedForElicitation && res.elicitation) {
        rec.state = "input-required";
        rec.pendingElicitId = res.elicitation.elicit_id;
        rec.message = res.elicitation.prompt;
        rec.updatedAtMs = Date.now();
        return { jsonrpc: "2.0", id: reqId, result: taskToDict(rec) };
      }
      if (res.preview && res.pausedForHuman && res.confirmToken) {
        rec.state = "input-required";
        rec.pendingConfirmToken = res.confirmToken;
        rec.message = `Confirmation required for '${rec.target}'`;
        rec.updatedAtMs = Date.now();
        return { jsonrpc: "2.0", id: reqId, result: taskToDict(rec) };
      }
      if (res.handle) {
        checkClearance(this.callerClearance, res.handle.policy, `a2a_task:${rec.taskId}`);
        const l1 = this.kernel.store.inspect(res.handle.ref_id, "fields", { clearance: this.callerClearance });
        if (res.compensateHandle) rec.compensateHandles.push(res.compensateHandle);
        rec.state = "completed";
        rec.message = res.handle.l0_summary;
        rec.updatedAtMs = Date.now();
        rec.artifacts = [{
          name: res.handle.label,
          parts: [{ type: "data", data: l1.data }],
          metadata: { sxp_ref: res.handle.short_id, sxp_ref_id: res.handle.ref_id, provenance: res.handle.provenance },
        }];
      }
      return { jsonrpc: "2.0", id: reqId, result: taskToDict(rec) };
    } catch (err) {
      rec.state = "failed";
      rec.message = err instanceof Error ? err.message : String(err);
      rec.updatedAtMs = Date.now();
      return { jsonrpc: "2.0", id: reqId, result: taskToDict(rec) };
    }
  }
}
