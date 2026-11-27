import { ElicitationNeeded } from "../apps.js";
import { contentHash } from "../canonical.js";
import { attenuateCapability, type AgentKernel, type TargetConfig } from "../kernel.js";
import { canAccessPolicy, DEFAULT_CLEARANCE, intersectClearance } from "../privacy.js";
import { EFFECT_RANK, SXPError, SXP_VERSION, type Clearance } from "../types.js";

const PUBLIC_CLEARANCE: Clearance = { ...DEFAULT_CLEARANCE, max_classification: "public" };

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function generateA2AAgentCard(
  kernel: AgentKernel, baseUrl = "https://agent.local", clearance = PUBLIC_CLEARANCE, protocolVersion: "1.0" | "0.3" | "0.3.0" = "1.0",
): Record<string, unknown> {
  const url = baseUrl.replace(/\/$/, "");
  const card = {
    name: kernel.agentId, description: `Run registered tools on ${kernel.agentId}.`, version: SXP_VERSION,
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["text/plain", "application/json"], defaultOutputModes: ["application/json"],
    skills: kernel.listPublicTools(clearance).map((t) => ({
      id: t.name, name: t.name, description: t.description || `Execute ${t.name}`, tags: [t.effect],
    })),
  };
  if (protocolVersion !== "1.0") return { ...card, url, protocolVersion: "0.3.0", preferredTransport: "JSONRPC" };
  return {
    ...card,
    supportedInterfaces: ["1.0", "0.3"].map((version) => ({ url, protocolBinding: "JSONRPC", protocolVersion: version })),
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
      if (isObject(raw)) {
        const task = isObject(raw.task) ? raw.task : raw;
        const status = isObject(task.status) ? task.status : undefined;
        if (status?.state === "input-required" || status?.state === "TASK_STATE_INPUT_REQUIRED") {
          const message = isObject(status.message) ? status.message : {};
          const parts = Array.isArray(message.parts) ? message.parts : [];
          const text = parts.filter(isObject).map((part) => part.text).filter((part) => typeof part === "string").join("\n");
          const msg = text || (typeof message.text === "string" ? message.text : "Remote A2A agent requires input.");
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
  contextId: string;
  target: string;
  previewWrites: boolean;
  args: Record<string, unknown>;
  state: "working" | "input-required" | "completed" | "failed" | "canceled";
  message: string;
  artifacts: Array<Record<string, unknown>>;
  pendingElicitId?: string;
  pendingConfirmToken?: string;
  compensateHandles: string[];
  updatedAtMs: number;
}

function taskToDict(rec: A2ATaskRecord, kernel: AgentKernel, clearance: Clearance, v1 = false): Record<string, unknown> {
  const message = {
    messageId: `${rec.taskId}-${rec.updatedAtMs}`, contextId: rec.contextId, taskId: rec.taskId,
    role: v1 ? "ROLE_AGENT" : "agent",
    parts: [v1 ? { text: rec.message } : { kind: "text", text: rec.message }],
    ...(v1 ? {} : { kind: "message" }),
  };
  const artifacts = rec.artifacts.flatMap((item) => {
    const metadata = item.metadata as { sxp_ref_id: string };
    const handle = kernel.store.getHandle(metadata.sxp_ref_id);
    if (!handle || (handle.expires_at_ms != null && Date.now() > handle.expires_at_ms) || !canAccessPolicy(clearance, handle.policy)) return [];
    if (rec.state === "completed") message.parts[0].text = handle.l0_summary;
    const data = kernel.store.inspect(handle.ref_id, "fields", { clearance }).data;
    return [{ ...structuredClone(item), parts: [v1 ? { data } : { kind: "data", data }] }];
  });
  return {
    id: rec.taskId, contextId: rec.contextId,
    status: {
      state: v1 ? `TASK_STATE_${rec.state.toUpperCase().replaceAll("-", "_")}` : rec.state,
      timestamp: new Date(rec.updatedAtMs).toISOString(), message,
    },
    artifacts,
    ...(v1 ? {} : { kind: "task" }),
  };
}

function rpcError(id: unknown, code: number, message: string): Record<string, unknown> {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

export class A2ABridge {
  readonly kernel: AgentKernel;
  readonly baseUrl: string;
  readonly callerClearance: Clearance;
  readonly tasks = new Map<string, A2ATaskRecord>();
  private readonly trustedInput: boolean;
  private readonly maxTasks: number;
  private readonly retentionMs: number;
  private readonly messages = new Map<string, { taskId?: string; fingerprint: string; result: Promise<{ taskId: string } | { error: unknown }> }>();
  private readonly namespace = crypto.randomUUID();

  constructor(kernel: AgentKernel, opts?: { baseUrl?: string; callerClearance?: Clearance; trustedInput?: boolean; maxTasks?: number; retentionMs?: number }) {
    this.maxTasks = opts?.maxTasks ?? 4096;
    this.retentionMs = opts?.retentionMs ?? 3_600_000;
    if (![this.maxTasks, this.retentionMs].every((v) => Number.isSafeInteger(v) && v > 0)) throw new RangeError("Invalid A2A task limits.");
    this.kernel = kernel;
    this.baseUrl = opts?.baseUrl ?? "https://agent.local";
    this.callerClearance = opts?.callerClearance ?? PUBLIC_CLEARANCE;
    this.trustedInput = opts?.trustedInput ?? false;
  }

  private pruneTasks(): void {
    const cutoff = Date.now() - this.retentionMs;
    const expired = new Set<string>();
    for (const [id, task] of this.tasks) {
      if (task.state !== "working" && task.updatedAtMs <= cutoff) {
        this.tasks.delete(id);
        expired.add(id);
      }
    }
    if (expired.size) {
      for (const [id, entry] of this.messages) {
        if (entry.taskId && expired.has(entry.taskId)) this.messages.delete(id);
      }
    }
  }

  generateAgentCard(protocolVersion: "1.0" | "0.3" | "0.3.0" = "1.0"): Record<string, unknown> {
    return generateA2AAgentCard(this.kernel, this.baseUrl, this.callerClearance, protocolVersion);
  }

  private messageParams(params: Record<string, unknown>, v1: boolean): Record<string, unknown> {
    const message = params.message;
    if (!isObject(message) || message.role !== (v1 ? "ROLE_USER" : "user")) throw new Error("A user message is required.");
    const { messageId, parts, contextId, taskId } = message;
    if (typeof messageId !== "string" || !messageId || !Array.isArray(parts) || parts.length === 0) {
      throw new Error("A messageId and at least one part are required.");
    }
    let args: Record<string, unknown> = {};
    const texts: string[] = [];
    const metadata = message.metadata ?? {};
    if (!isObject(metadata)) throw new Error("Message metadata must be an object.");
    let target = metadata["sxp.skill"];
    for (const part of parts) {
      if (!isObject(part)) throw new Error("Invalid message part.");
      if (typeof part.text === "string" && !Object.hasOwn(part, "data")) texts.push(part.text);
      else if (isObject(part.data) && !Object.hasOwn(part, "text")) {
        const data = part.data;
        if (typeof data.skill === "string" && isObject(data.args)) {
          if (target != null && target !== data.skill) throw new Error("Message contains conflicting skill IDs.");
          target = data.skill;
          args = { ...args, ...data.args };
        } else args = { ...args, ...data };
      } else throw new Error("SXP accepts text parts and object-valued data parts.");
    }
    if (texts.length && !Object.hasOwn(args, "text")) args.text = texts.join("\n");
    if ([taskId, contextId, target].some((id) => id != null && (typeof id !== "string" || !id))) {
      throw new Error("Task, context and skill IDs must be nonempty strings.");
    }
    return { id: taskId, context: contextId, skill: target, args, input: args, preview: metadata["sxp.preview"] === true, messageId };
  }

  async handleJsonRpc(request: { id?: unknown; method: string; params?: Record<string, unknown> }): Promise<Record<string, unknown>> {
    this.pruneTasks();
    const { id, method } = request;
    const params = request.params ?? {};
    if (!isObject(params)) return rpcError(id, -32602, "Parameters must be an object.");
    if (method === "SendMessage" || method === "message/send" || method === "tasks/send") {
      const v1 = method === "SendMessage";
      return v1 || Object.hasOwn(params, "message") ? this.sendMessage(id, params, v1) : this.handleSend(id, params);
    }
    if (["GetTask", "tasks/get", "CancelTask", "tasks/cancel"].includes(method)) {
      if (typeof params.id !== "string") return rpcError(id, -32602, "Task ID must be a string.");
      const rec = this.tasks.get(params.id);
      if (!rec) return rpcError(id, -32001, "Task not found");
      if (method === "CancelTask" || method === "tasks/cancel") {
        if (rec.state === "working" || (method === "CancelTask" && rec.state !== "input-required")) {
          return rpcError(id, -32002, "Task cannot be canceled");
        }
        const rolled = [...rec.compensateHandles].reverse().filter((handle) => this.kernel.rollbackHandle(handle));
        rec.args = {};
        rec.state = "canceled";
        rec.message = `Task canceled; rolled back ${rolled.length} handle(s).`;
        rec.updatedAtMs = Date.now();
      }
      return { jsonrpc: "2.0", id, result: taskToDict(rec, this.kernel, this.callerClearance, method === "GetTask" || method === "CancelTask") };
    }
    return rpcError(id, -32601, `Unsupported A2A method: ${method}`);
  }

  private async sendMessage(id: unknown, params: Record<string, unknown>, v1: boolean): Promise<Record<string, unknown>> {
    let parsed: Record<string, unknown>, fingerprint: string;
    try {
      const snapshot = structuredClone(params);
      parsed = this.messageParams(snapshot, v1);
      fingerprint = await contentHash([v1, snapshot]);
    } catch (err) {
      return rpcError(id, -32602, err instanceof Error ? err.message : "Invalid message.");
    }
    const messageId = String(parsed.messageId);
    let entry = this.messages.get(messageId);
    if (entry && entry.fingerprint !== fingerprint) return rpcError(id, -32602, "Message ID was reused with different content.");
    if (!entry) {
      if (this.messages.size >= 4 * this.maxTasks) return rpcError(id, -32000, "Message retention capacity reached.");
      const result = Promise.resolve().then(async () => {
        const response = await this.handleSend(id, parsed);
        if (!isObject(response.result)) {
          this.messages.delete(messageId);
          return { error: response.error };
        }
        const taskId = String(response.result.id);
        this.messages.get(messageId)!.taskId = taskId;
        return { taskId };
      }).catch((error: unknown) => {
        this.messages.delete(messageId);
        throw error;
      });
      entry = { fingerprint, result };
      this.messages.set(messageId, entry);
    }
    const outcome = await entry.result;
    if ("error" in outcome) return { jsonrpc: "2.0", id, error: outcome.error };
    const record = this.tasks.get(outcome.taskId);
    if (!record) return rpcError(id, -32001, "Task not found");
    const task = taskToDict(record, this.kernel, this.callerClearance, v1);
    return { jsonrpc: "2.0", id, result: v1 ? { task } : task };
  }

  approveTask(taskId: string): void {
    this.pruneTasks();
    const task = this.tasks.get(taskId);
    const token = task?.state === "input-required" && task.pendingConfirmToken;
    if (!token) throw new Error("Task is not awaiting approval.");
    this.kernel.approvePreview(token);
  }

  async streamSse(params: Record<string, unknown>): Promise<string[]> {
    this.pruneTasks();
    const resp = await this.handleSend("sse", params);
    if (resp.error) return [`event: error\ndata: ${JSON.stringify(resp.error)}\n\n`];
    const task = resp.result as Record<string, unknown>;
    const chunks = [`event: task.status\ndata: ${JSON.stringify({ id: task.id, status: task.status })}\n\n`];
    for (const art of (task.artifacts as Array<Record<string, unknown>> | undefined) ?? []) {
      chunks.push(`event: task.artifact\ndata: ${JSON.stringify({ id: task.id, artifact: art })}\n\n`);
    }
    return chunks;
  }

  private async handleSend(id: unknown, params: Record<string, unknown>): Promise<Record<string, unknown>> {
    const tid = params.id ?? `task_${crypto.randomUUID()}`;
    if (typeof tid !== "string") return rpcError(id, -32602, "Task ID must be a string.");
    const existing = this.tasks.get(tid);
    if (existing) {
      if (params.context != null && params.context !== existing.contextId) return rpcError(id, -32001, "Task not found in this context");
      if (existing.state !== "input-required") return rpcError(id, -32002, "Task is not awaiting input.");
      const reply = params.input ?? {};
      if (!isObject(reply)) return rpcError(id, -32602, "Task input must be an object.");
      if (existing.pendingConfirmToken) return this.executeTask(id, existing, false, existing.pendingConfirmToken);
      if (existing.pendingElicitId) {
        try {
          this.kernel.resolveElicitationResponse(existing.pendingElicitId, reply);
        } catch {
          return rpcError(id, -32602, "Invalid elicitation response.");
        }
        existing.args = { ...existing.args, ...reply };
        existing.pendingElicitId = undefined;
      }
      return this.executeTask(id, existing);
    }
    if (params.messageId !== undefined && params.id != null) return rpcError(id, -32001, "Task not found");
    let target = params.skill ?? params.target;
    if (target == null && params.messageId !== undefined) {
      const skills = this.kernel.listPublicTools(this.callerClearance);
      if (skills.length !== 1) return rpcError(id, -32602, "Select a skill using message.metadata['sxp.skill'].");
      target = skills[0].name;
    }
    const args = params.args ?? {};
    if (typeof target !== "string" || !isObject(args)) return rpcError(id, -32602, "A skill and object-valued arguments are required.");
    const spec = this.kernel.targets.get(target);
    if (!spec || !canAccessPolicy(this.callerClearance, spec.outputPolicy ?? { classification: "internal" })) {
      return rpcError(id, -32003, "Skill is unavailable at this clearance.");
    }
    if (this.tasks.size >= this.maxTasks) return rpcError(id, -32000, "Task retention capacity reached.");
    const rec: A2ATaskRecord = {
      taskId: tid, contextId: typeof params.context === "string" ? params.context : `ctx_${crypto.randomUUID()}`,
      target, previewWrites: params.messageId !== undefined, args: structuredClone(args), state: "working", message: "", artifacts: [], compensateHandles: [], updatedAtMs: Date.now(),
    };
    this.tasks.set(tid, rec);
    return this.executeTask(id, rec, params.preview === true);
  }

  private async executeTask(id: unknown, rec: A2ATaskRecord, preview = false, confirmToken?: string): Promise<Record<string, unknown>> {
    rec.state = "working";
    try {
      const parent = this.kernel.capability;
      const clearance = intersectClearance(parent.clearance ?? DEFAULT_CLEARANCE, this.callerClearance);
      const capability = attenuateCapability(parent, {
        subject: parent.subject, clearance, ...(this.trustedInput ? {} : { taint: "untrusted_data", max_effect: "read" }),
      });
      const effect = this.kernel.targets.get(rec.target)?.effect ?? "read";
      if (rec.previewWrites && effect !== "read" && !confirmToken) {
        if (EFFECT_RANK[effect] > EFFECT_RANK[capability.max_effect] || this.kernel.dag.branchTaint.get(this.kernel.activeBranch)) {
          throw new SXPError("CAPABILITY_ESCALATION", "The bridge lacks authority to commit this action.");
        }
        preview = true;
      }
      const res = await this.kernel.callInbound("a2a", `${this.namespace}_${rec.taskId}`, rec.target, rec.args, {
        preview, confirmToken, capability,
      });
      if (res.pausedForElicitation && res.elicitation) {
        rec.pendingConfirmToken = undefined;
        rec.state = "input-required";
        rec.pendingElicitId = res.elicitation.elicit_id;
        rec.message = res.elicitation.prompt;
      } else if (res.preview && res.confirmToken) {
        rec.state = "input-required";
        rec.pendingConfirmToken = res.confirmToken;
        rec.message = res.pausedForHuman ? "Awaiting human approval." : "Awaiting commit.";
      } else if (res.handle) {
        const handle = res.handle;
        if (res.compensateHandle) rec.compensateHandles.push(res.compensateHandle);
        rec.state = "completed";
        rec.message = "Completed.";
        rec.pendingConfirmToken = undefined;
        rec.artifacts = [{
          artifactId: `${rec.taskId}-result`, name: handle.label, parts: [],
          metadata: { sxp_ref: handle.short_id, sxp_ref_id: handle.ref_id, provenance: handle.provenance },
        }];
      }
    } catch (err) {
      const waiting = err instanceof SXPError && err.code === "HUMAN_APPROVAL_REQUIRED";
      rec.state = waiting ? "input-required" : "failed";
      rec.message = waiting ? "Awaiting human approval." : "Skill execution failed.";
    }
    if (rec.state === "completed" || rec.state === "failed") rec.args = {};
    rec.updatedAtMs = Date.now();
    return { jsonrpc: "2.0", id, result: taskToDict(rec, this.kernel, this.callerClearance) };
  }
}
