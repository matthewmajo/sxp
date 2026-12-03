import { AgentKernel, type CallResult } from "../kernel.js";
import { micros, type Grant } from "../grants.js";
import {DEFAULT_POLICY} from "../privacy.js";
import { canonicalJson, contentHash } from "../canonical.js";
import { NotCommittedError, OutcomeUncertainError, SXPError, type DataPolicy, type EffectClass, type Clearance, AuthRequiredError } from "../types.js";
import { effectToMcpAnnotations, handleInboundMcpJsonRpc } from "./mcp.js";
import { createMcpGuardHandler, type McpGuardOptions } from "./mcp-proxy.js";
import { digest, PREVIEW, sign, verifySigned } from "./descriptors.js";

type Obj = Record<string, unknown>;
type Message = {id?: unknown; method: string; params?: Obj};
type Identity = { tenant_id: string; subject: string; capabilities: unknown };
type Tool = { effect: EffectClass; inputSchema: Obj; description: string; policy: DataPolicy; openWorld?: boolean;
  quote?: (args: Obj) => number; preview?: (args: Obj) => string };

// Reject unsupported constraints at registration so the advertised schema matches execution.
function checkSchema(schema: Obj): void {
  const keys = ["type", "properties", "required", "additionalProperties", "items", "enum", "description", "title", "default"];
  if (!schema || typeof schema !== "object" || Array.isArray(schema) ||
      !["object", "array", "integer", "number", "string", "boolean", "null"].includes(String(schema.type)) ||
      Object.keys(schema).some(k => !keys.includes(k))) throw TypeError("Unsupported provider input schema");
  if (schema.required !== undefined && (!Array.isArray(schema.required) || !schema.required.every(k => typeof k === "string")))
    throw TypeError("Invalid required fields");
  if (schema.enum !== undefined && (!Array.isArray(schema.enum) || !schema.enum.length)) throw TypeError("Invalid enum");
  if (schema.properties !== undefined) {
    if (!schema.properties || typeof schema.properties !== "object" || Array.isArray(schema.properties)) throw TypeError("Invalid properties");
    Object.values(schema.properties).forEach(checkSchema);
  }
  if (schema.items !== undefined) checkSchema(schema.items as Obj);
  if (schema.additionalProperties !== undefined && typeof schema.additionalProperties !== "boolean") checkSchema(schema.additionalProperties as Obj);
}

function check(value: unknown, schema: Obj): void {
  const type = Array.isArray(value) ? "array" : value === null ? "null" : typeof value;
  if (schema.type === "integer" ? !Number.isSafeInteger(value) : schema.type !== type)
    throw new NotCommittedError("Invalid tool input type");
  if (Array.isArray(schema.enum) && !schema.enum.some(v => canonicalJson(v) === canonicalJson(value))) throw new NotCommittedError("Invalid enum value");
  if (type === "object") {
    const args = value as Obj, props = (schema.properties ?? {}) as Record<string, Obj>;
    if (((schema.required ?? []) as string[]).some(k => !Object.hasOwn(args, k))) throw new NotCommittedError("Missing tool argument");
    for (const k of Object.keys(args)) {
      if (Object.hasOwn(props, k)) check(args[k], props[k]);
      else if (typeof schema.additionalProperties === "object") check(args[k], schema.additionalProperties as Obj);
      else if (schema.additionalProperties === false) throw new NotCommittedError("Unexpected tool argument");
    }
  }
  if (Array.isArray(value) && schema.items) value.forEach(v => check(v, schema.items as Obj));
}

function refIds(kernel: AgentKernel, value: unknown): unknown {
  if (Array.isArray(value)) return value.map(v => refIds(kernel, v));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k,v]) => [k, refIds(kernel, v)]));
  if (typeof value === "string" && (value.startsWith("REF#") || value.startsWith("sxp-ref://"))) {
    const handle = kernel.store.getHandle(value.replace("sxp-ref://", ""));
    if (!handle) throw new SXPError("UNKNOWN_REF", "Unknown reference");
    return handle.ref_id;
  }
  return value;
}

export class McpServer {
  readonly kernel: AgentKernel;
  private readonly key: Uint8Array;
  private readonly keyRing: Readonly<Record<string, Uint8Array>>;
  private readonly alg: string;
  private readonly kid: string;
  private readonly allowedAlgs: readonly string[];
  private readonly ceiling: number;
  private readonly tools = new Map<string, Tool>();
  constructor(private opts: {kernel?: AgentKernel; signingKey?: Uint8Array; maxSpendUsd?: number; ttlMs?: number;
    alg?: string; kid?: string; allowedAlgs?: readonly string[]; keyRing?: Readonly<Record<string, Uint8Array>>} = {}) {
    this.kernel = opts.kernel ?? new AgentKernel();
    if (!opts.kernel) this.kernel.capability = { ...this.kernel.capability, max_effect: "irreversible" };
    this.alg = opts.alg ?? "hmac-sha256";
    this.kid = opts.kid ?? "default";
    const allowedAlgs = opts.allowedAlgs ?? ["hmac-sha256"];
    if (this.alg !== "hmac-sha256" || !Array.isArray(allowedAlgs) || !allowedAlgs.includes(this.alg) ||
        typeof this.kid !== "string" || !this.kid) throw TypeError("Invalid signing algorithm or key ID");
    this.allowedAlgs = [...allowedAlgs];
    const keyRing = opts.keyRing ?? {[this.kid]: opts.signingKey ?? crypto.getRandomValues(new Uint8Array(32))};
    this.keyRing = Object.fromEntries(Object.entries(keyRing).map(([id, key]) =>
      [id, key instanceof Uint8Array ? new Uint8Array(key) : key]));
    const selected = Object.hasOwn(this.keyRing, this.kid) ? this.keyRing[this.kid] : undefined;
    if (!(selected instanceof Uint8Array) || selected.byteLength < 32) throw TypeError("Active signing key must contain at least 32 bytes");
    this.key = selected;
    this.ceiling = micros(opts.maxSpendUsd ?? 0);
  }
  tool<A extends Obj>(name: string, options: { effect?: EffectClass | "write"; openWorld?: boolean; redactFields?: string[];
    policy?: DataPolicy | DataPolicy["classification"]; description?: string; inputSchema: Obj; acceptsRef?: boolean;
    sinkClearance?: Clearance; validate?: (args: A) => boolean | void; preview?: (args: A) => string; quote?: (args: A) => number },
    fn: (args: A) => unknown) {
    if (this.tools.has(name)) throw Error("Duplicate tool");
    checkSchema(options.inputSchema);
    const effect = options.effect === "write" ? "unverified_write" : options.effect ?? "unverified_write";
    const policy = typeof options.policy === "object" ? structuredClone(options.policy) : {classification: options.policy ?? (options.redactFields?.length ? "confidential" : "internal")};
    if (options.redactFields) policy.pii_fields = [...new Set([...(policy.pii_fields ?? []), ...options.redactFields])];
    const spec = {effect, policy, openWorld: options.openWorld, description: options.description ?? "",
      inputSchema: structuredClone(options.inputSchema), preview: options.preview as Tool["preview"], quote: options.quote as Tool["quote"]};
    this.kernel.registerTool({name, ...spec, outputPolicy: policy, retainForPipe: !!policy.pii_fields?.length, acceptsRef: options.acceptsRef, sinkClearance: options.sinkClearance,
      fn: args => {
        try {
          check(args, spec.inputSchema);
          if (options.validate?.(structuredClone(args) as A) === false) throw Error();
        } catch { throw new NotCommittedError("Input failed provider validation"); }
        return fn(args as A);
      }});
    this.tools.set(name, spec);
    return this;
  }

  async dispatch(req: Message, principal: string, tenant = "local", headers: Record<string,string> = {}) {
    if (!principal) throw new AuthRequiredError("Authenticated subject required");
    if (!Object.hasOwn(req, "id")) return null;
    const params = req.params ?? {}, name = params.name as string, reply = {jsonrpc: "2.0", id: req.id};
    if ((headers["mcp-method"] && headers["mcp-method"] !== req.method) || (headers["mcp-name"] && headers["mcp-name"] !== name))
      throw new SXPError("ROUTING_MISMATCH", "MCP routing headers disagree");
    const visible = (name: string) => this.kernel.metadataVisibleTo(this.kernel.targets.get(name)!, this.kernel.capability.clearance!);
    if (req.method === "tools/list") {
      const tools = [...this.tools.keys()].sort().filter(visible).map(name => {
        const spec = this.tools.get(name)!;
        return {name, description: spec.description, inputSchema: spec.inputSchema, annotations: effectToMcpAnnotations(spec.effect, spec.openWorld)};
      });
      return {...reply, result: {tools, cacheScope: "private", ttlMs: this.opts.ttlMs ?? 0}};
    }
    if (["server/discover", "initialize", "ping"].includes(req.method)) return handleInboundMcpJsonRpc(this.kernel, req);
    const spec = this.tools.get(name);
    if (req.method !== "tools/call" || !spec || !visible(name)) throw new SXPError("UNKNOWN_TARGET", "Unknown method or tool");
    if (headers["sxp-effect"] && headers["sxp-effect"] !== spec.effect) throw new SXPError("ROUTING_MISMATCH", "Effect header disagrees");
    const args = (params.arguments ?? {}) as Obj, grant = params.grant as Grant | undefined;
    const amount = spec.quote?.(structuredClone(args)) ?? 0, cost = micros(amount);
    const bounds = grant === undefined ? undefined : await this.kernel.verifyGrant(grant);
    const fields = {grant_id: bounds?.grantId ?? null, principal, tool: name, args_sha256: await digest("sxp-args-v1", {args}), quoted_cost_usd: amount};
    let confirmToken: string | undefined, idem: string | undefined;
    const resume = "requestState" in params || "inputResponses" in params;
    if (resume || spec.effect !== "read" || (bounds && cost > bounds.previewMicros)) {
      const preview = await this.kernel.call(name, args, {preview: true, grant, quotedCostUsd: amount});
      confirmToken = preview.confirmToken!;
      try {
        const summary = (spec.preview?.(structuredClone(args)) ?? ("Preview " + name + " with effect " + spec.effect + ".")).slice(0, 512);
        const binding = await digest("sxp-preview-binding-v1", {tenant, grant: grant ?? null, effect: spec.effect, schema: spec.inputSchema, policy: {...DEFAULT_POLICY,...spec.policy}, state: await contentHash({args}), summary, inputs: this.kernel.targets.get(name)?.acceptsRef ? refIds(this.kernel, args) : args});
        if (!resume) {
          const lease = await sign(this.key, PREVIEW, {...fields, lease_id: crypto.randomUUID(), idempotency_key: crypto.randomUUID(), exp: Math.floor(Date.now()/1000) + 60}, undefined, {alg: this.alg, kid: this.kid});
          await this.kernel.stateStore.issuePreview(String(lease.lease_id), binding, Number(lease.exp));
          const form = {mode: "form", message: ("Approve " + name + " for USD " + amount + "? " + summary).slice(0, 768),
            requestedSchema: {type: "object", properties: {}}};
          return {...reply, result: {resultType: "input_required", inputRequests: {approval: {method: "elicitation/create", params: form}}, requestState: lease}};
        }
        const lease = await verifySigned(undefined, PREVIEW, params.requestState as Obj, undefined,
          {allowedAlgs: this.allowedAlgs, keyRing: this.keyRing});
        if (Object.entries(fields).some(([k,v]) => lease[k] !== v) || !['{"approval":{"action":"accept"}}', '{"approval":{"action":"accept","content":{}}}'].includes(canonicalJson(params.inputResponses ?? null)) ||
            !await this.kernel.stateStore.replaceIfEqual("mrtr:" + lease.lease_id, {binding, exp:lease.exp}, null)) throw new SXPError("INVALID_PREVIEW", "Invalid or consumed preview");
        this.kernel.approvePreview(confirmToken);
        idem = String(lease.idempotency_key);
      } finally { if (idem === undefined) this.kernel.rejectPreview(confirmToken); }
    }
    const ledger = "provider-micros:" + tenant;
    const result = await this.kernel.call(name, args, {grant, confirmToken, idempotencyKey: idem, quotedCostUsd: amount,
      providerHold: {key: ledger, cost, limit: this.ceiling, trackOutcome: !!idem}});
    const ref = result.handle!.ref_id;
    return {...reply, result: {content: [{type: "text", text: "sxp-ref://" + ref}], structuredContent: {ref}}};
  }
}
export class TenantRouter<T extends McpServer | AgentKernel = McpServer> {
  private readonly pool = new Map<string, T>();
  private queue: Promise<unknown> = Promise.resolve();
  constructor(private authenticate: (headers: Headers) => Identity | Promise<Identity>, private factory: (id: Identity) => T | Promise<T>, private capacity = 64) {
    if (!Number.isSafeInteger(capacity) || capacity < 1) throw RangeError("Invalid tenant capacity");
  }
  run<R>(headers: Headers, dispatch: (app: T, identity: Identity) => Promise<R>): Promise<R> {
    const task = this.queue.then(async () => {
      const id = await this.authenticate(headers);
      if (!id || typeof id.tenant_id !== "string" || !id.tenant_id || typeof id.subject !== "string" || !id.subject || id.capabilities === undefined)
        throw new AuthRequiredError("Verified identity required");
      const key = canonicalJson([id.tenant_id, id.subject, id.capabilities]);
      let app = this.pool.get(key);
      if (app) this.pool.delete(key);
      else {
        app = await this.factory(id);
        if (this.pool.size === this.capacity) {
          const [key, victim] = this.pool.entries().next().value!;
          (victim instanceof McpServer ? victim.kernel : victim as AgentKernel).teardown();
          this.pool.delete(key);
        }
      }
      this.pool.set(key, app);
      return dispatch(app, id);
    });
    this.queue = task.catch(() => undefined);
    return task;
  }
  teardown() {
    for (const v of this.pool.values()) (v instanceof McpServer ? v.kernel : v as AgentKernel).teardown();
    this.pool.clear();
  }
}

export function createMcpServerHandler(server: McpServer | TenantRouter, opts: McpGuardOptions = {}) {
  return createMcpGuardHandler(server instanceof McpServer ? server.kernel : server, server instanceof TenantRouter ? {...opts, allowUnauthenticated: true} : opts, async (message, req) => {
    const headers = Object.fromEntries(req.headers);
    return server instanceof TenantRouter ? server.run(req.headers, (app, id) => app.dispatch(message, id.subject, id.tenant_id, headers)) :
      server.dispatch(message, "endpoint", "local", headers);
  });
}
