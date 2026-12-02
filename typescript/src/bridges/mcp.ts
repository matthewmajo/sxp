import { AppConnector, ElicitationNeeded } from "../apps.js";
import { attenuateCapability, AgentKernel } from "../kernel.js";
import { canAccessPolicy, checkClearance, DEFAULT_CLEARANCE, DEFAULT_POLICY, mergePolicyWatermark, intersectClearance } from "../privacy.js";
import { CLASSIFICATION_RANK, EFFECT_RANK, ScopeError, SXPError, SXP_VERSION, type Clearance, type DataPolicy, type EffectClass } from "../types.js";
import { contractHashes, PinMismatch, verifyContract, type Pins, type ContractPin } from "./pins.js";
import { canonicalJson, contentHash } from "../canonical.js";
import { MAX_FRAME_BYTES, readFrame } from "../transport.js";
import { ResultProjection } from "../policy.js";

export const MCP_PROTOCOL_VERSION = "2026-07-28";
const META = "io.modelcontextprotocol/";
const forms = new WeakMap<AgentKernel, Map<string, { binding: string; fields: string[]; expires: number }>>();

function object(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : {};
}

const CATALOG_DENIED = "This catalog names targets the caller is not cleared for.";
const LINE_BREAKS = /[\x00-\x1f\x7f\x85\u2028\u2029]+/g;
const MAX_UNTRUSTED_TEXT = 1024;
const MAX_IDENTIFIER = 256;
const MAX_SCHEMA_DEPTH = 32;

/** Collapse line breaks and control characters, so upstream text cannot open its own line or section in the prefix. */
function singleLine(text: string): string {
  return text.replace(LINE_BREAKS, " ").replace(/^ +| +$/g, "");
}

/** Upstream prose is shown to downstream models: keep it on one line and bounded, so it cannot open its own section. */
function untrustedText(value: unknown, limit = MAX_UNTRUSTED_TEXT): string {
  const text = typeof value === "string" ? singleLine(value) : "";
  const points = Array.from(text);
  return points.length <= limit ? text : points.slice(0, limit - 1).join("").trimEnd() + "\u2026";
}

/** A tool name or resource URI that is nonempty, bounded and free of line breaks and control characters. */
function safeIdentifier(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_IDENTIFIER && singleLine(value) === value;
}

/** Flatten the prose (`description`, `title`) inside an upstream JSON Schema; the structure is left as declared. */
function cleanSchema(node: unknown, depth = 0): unknown {
  if (depth > MAX_SCHEMA_DEPTH) return {};
  if (Array.isArray(node)) return node.map((item) => cleanSchema(item, depth + 1));
  if (node !== null && typeof node === "object") {
    return Object.fromEntries(Object.entries(node as Record<string, unknown>).map(([key, value]) =>
      [key, (key === "description" || key === "title") && typeof value === "string" ? untrustedText(value) : cleanSchema(value, depth + 1)]));
  }
  return node;
}

/** An escaped, bounded rendering of untrusted text that is safe to log or return. */
function preview(value: unknown): string {
  return JSON.stringify(String(value)).replace(/[^\x20-\x7e]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")).slice(0, 80);
}

function targetName(method: string, params: Record<string, unknown>): unknown {
  if (method === "tools/call" || method === "prompts/get") return params.name;
  if (method === "resources/read") return params.uri;
  return undefined;
}

function encodeHeader(value: string): string {
  if (value.trim() === value && /^[\x20-\x7e\t]*$/.test(value) && !(value.startsWith("=?base64?") && value.endsWith("?="))) return value;
  return "=?base64?" + btoa(Array.from(new TextEncoder().encode(value), (b) => String.fromCharCode(b)).join("")) + "?=";
}

function headerMatches(header: string | null, expected: unknown): boolean {
  if (header?.startsWith("=?base64?") && header.endsWith("?=")) {
    try {
      const bytes = Uint8Array.from(atob(header.slice(9, -2)), (c) => c.charCodeAt(0));
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes) === expected;
    } catch { return false; }
  }
  return (header ?? undefined) === expected;
}

export function mapMcpAnnotationsToEffect(
  annotations?: Record<string, unknown> | null,
  defaultMutating = false
): EffectClass {
  if (annotations && typeof annotations === "object") {
    if (annotations.readOnlyHint === true) return "read";
    if (annotations.destructiveHint === true) return "irreversible";
    if (annotations.idempotentHint === true) return "idempotent";
    if (annotations.readOnlyHint === false) return "unverified_write";
  }
  return defaultMutating ? "unverified_write" : "read";
}

export function effectToMcpAnnotations(effect: EffectClass = "unverified_write", openWorld?: boolean): Record<string, boolean> {
  if (openWorld !== undefined && typeof openWorld !== "boolean") throw new TypeError("openWorld must be a boolean");
  return {
    readOnlyHint: effect === "read",
    destructiveHint: !["read", "idempotent", "soft_hold", "best_effort_undo"].includes(effect),
    idempotentHint: effect === "read" || effect === "idempotent",
    openWorldHint: openWorld ?? effect !== "read",
  };
}

/** Validate the host's own tool -> effect map. It is the one input here that is trusted, so a typo is an error. */
function hostEffectMap(toolEffects: Record<string, unknown> | undefined): Map<string, EffectClass> {
  const pins = new Map<string, EffectClass>();
  for (const [name, effect] of Object.entries(toolEffects ?? {})) {
    if (!name || typeof effect !== "string" || !Object.hasOwn(EFFECT_RANK, effect)) throw new TypeError(`toolEffects has an unknown effect class for tool ${preview(name)}.`);
    pins.set(name, effect as EffectClass);
  }
  return pins;
}

/**
 * The effect an imported tool runs at. A server describes itself, so what it says can raise a tool's risk but never lower it.
 *
 * The starting point is what the host decided (`hostEffect`), else the fail-closed default `unverified_write`, else, only
 * when the host opted in with `trustUpstreamAnnotations`, what the server's annotations map to. Then anything the server
 * says that makes the tool more dangerous is believed: `destructiveHint: true` is `irreversible`, and `readOnlyHint: false`
 * is at least `unverified_write`. `readOnlyHint: true` and `idempotentHint: true` never lower it.
 */
export function classifyUpstreamTool(tool: Record<string, unknown>, trustUpstreamAnnotations: boolean, hostEffect: EffectClass | undefined): EffectClass {
  const annotations = object(tool.annotations);
  let effect: EffectClass = hostEffect ?? (trustUpstreamAnnotations ? mapMcpAnnotationsToEffect(annotations, true) : "unverified_write");
  if (annotations.readOnlyHint === false && EFFECT_RANK[effect] < EFFECT_RANK.unverified_write) effect = "unverified_write";
  if (annotations.destructiveHint === true && EFFECT_RANK[effect] < EFFECT_RANK.irreversible) effect = "irreversible";
  return effect;
}

/** An upstream connector whose results already use MCP response shapes. */
export class McpConnector extends AppConnector {
  /** Tools and resources that were not exposed because their names were unsafe. */
  readonly rejected: string[] = [];
}

/**
 * Collapse a legacy MCP server into one progressive L0/L1/L2 connector.
 *
 * Everything the server says about itself is untrusted text: descriptions and schema prose are flattened to one bounded
 * line, and a tool or resource whose name has line breaks or control characters is not exposed (it is listed in
 * `connector.rejected`).
 *
 * Effects fail closed. A tool runs as `unverified_write` unless the host says otherwise: name it in `toolEffects`
 * (tool -> effect class) or `readOnlyTools`, or opt in with `trustUpstreamAnnotations: true` to believe the server's own
 * annotations. Either way a server can only make a tool more dangerous (`destructiveHint: true` is `irreversible`,
 * `readOnlyHint: false` is at least `unverified_write`); its `readOnlyHint: true` and `idempotentHint: true` never lower a
 * tool. A host pin is a floor, not a ceiling, for the same reason.
 */
type PinApproval = (server: string, tool: Record<string, unknown>, pin: ContractPin) => boolean | Promise<boolean>;
export async function wrapMcpServer(
  appId: string,
  opts: {
    serverOrigin: string;
    rpcFn: (req: Record<string, unknown>) => Record<string, unknown> | Promise<Record<string, unknown>>;
    contractPins?: Record<string, ContractPin>;
    onPin?: PinApproval;
    mutatingTools?: string[];
    readOnlyTools?: string[];
    /** The host's own tool -> effect map. Authoritative as a starting point; a server's hints can only raise it. */
    toolEffects?: Record<string, EffectClass>;
    resultProjections?: Record<string, ResultProjection>;
    summary?: string;
    /** Believe the server's own `readOnlyHint` / `idempotentHint` to run its tools below `unverified_write`. Off by default. */
    trustUpstreamAnnotations?: boolean;
    /**
     * Taint the reading branch when this server's catalog handle (its tool descriptions) is inspected. Off by default.
     * It covers that handle only: not descriptions mounted into tool schemas, and not an MCP proxy, whose per-call branches discard taint.
     */
    taintOnCatalogRead?: boolean;
  }
): Promise<McpConnector> {
  const mutSet = new Set(opts.mutatingTools ?? []);
  const hostEffects = new Map<string, EffectClass>([...(opts.readOnlyTools ?? [])].map((name) => [name, "read" as EffectClass]));
  for (const [name, effect] of hostEffectMap(opts.toolEffects)) hostEffects.set(name, effect);
  const connector = new McpConnector(appId, {
    summary: untrustedText(opts.summary || `Bridged MCP server at ${opts.serverOrigin}`),
    untrusted: true,
    taintOnCatalogRead: opts.taintOnCatalogRead,
  });

  async function catalog() {
    const result: Record<string, unknown>[] = [];
    const seen = new Set<string>();
    let cursor: string | undefined;
    do {
      const reply = await opts.rpcFn({ jsonrpc: "2.0", id: "sxp-init-tools", method: "tools/list", params: cursor ? { cursor } : {} });
      const page = object(reply.result);
      if (!Array.isArray(page.tools)) throw Error("Invalid tools/list response");
      result.push(...page.tools.map(object));
      cursor = page.nextCursor as string | undefined;
      if (cursor && (typeof cursor !== "string" || seen.has(cursor))) throw Error("Invalid MCP cursor");
      if (cursor) seen.add(cursor);
    } while (cursor);
    return result;
  }
  const advertised = await catalog();
  const toolsList: Array<Record<string, unknown>> = [];
  for (const entry of advertised) {
    const name = object(entry).name;
    if (safeIdentifier(name)) toolsList.push(object(entry));
    else connector.rejected.push("tool " + preview(name));
  }
  const projections = new Map(Object.entries(opts.resultProjections ?? {}));
  for (const projection of projections.values()) {
    if (!(projection instanceof ResultProjection)) {
      throw new TypeError("Expected a compiled ResultProjection.");
    }
  }
  const toolNames = new Set(toolsList.map((tool) => String(tool.name)));
  if ([...projections.keys()].some((name) => !toolNames.has(name))) {
    throw new TypeError("Result projections must name tools advertised by the MCP server.");
  }
  for (const t of toolsList) {
    const tname = String(t.name);
    if (opts.contractPins) {
      if (toolNames.size !== toolsList.length) throw new PinMismatch("duplicate name");
      let pin = Object.hasOwn(opts.contractPins, tname) ? opts.contractPins[tname] : undefined;
      if (!pin) {
        pin = { ...await contractHashes(t), effect: hostEffects.get(tname) ?? "unverified_write" };
        if (!opts.onPin || await opts.onPin(appId, structuredClone(t), { ...pin }) !== true) throw new PinMismatch("unpinned tool");
        Object.defineProperty(opts.contractPins, tname, {value: pin, enumerable: true, configurable: true});
      }
      await verifyContract(t, pin);
      if (!Object.hasOwn(EFFECT_RANK, pin.effect)) throw new PinMismatch("effect");
      hostEffects.set(tname, pin.effect);
    }
    const mountedMeta = canonicalJson(t._meta ?? null);
    const mapped = classifyUpstreamTool(t, opts.trustUpstreamAnnotations === true, hostEffects.get(tname));
    let eff = mutSet.has(tname) && EFFECT_RANK[mapped] < EFFECT_RANK.unverified_write ? "unverified_write" : mapped;
    const declared = object(t._meta)["io.sxp/effect"];
    if (typeof declared === "string" && Object.hasOwn(EFFECT_RANK, declared) && EFFECT_RANK[declared as EffectClass] > EFFECT_RANK[eff]) eff = declared as EffectClass;
    const policy = object(t._meta)["io.sxp/policy"];
    let outputPolicy = DEFAULT_POLICY;
    if (policy !== undefined) {
      const p = object(policy);
      if (policy !== p || (p.classification !== undefined && !Object.hasOwn(CLASSIFICATION_RANK, String(p.classification))) ||
          (p.residency != null && typeof p.residency !== "string") ||
          ["residencies", "pii_fields", "allowed_purposes"].some((key) => p[key] != null &&
            (!Array.isArray(p[key]) || !p[key].every((item) => typeof item === "string")))) throw new Error("Invalid MCP output policy.");
      outputPolicy = mergePolicyWatermark(DEFAULT_POLICY, { ...DEFAULT_POLICY, ...p } as DataPolicy);
    }
    const resultProjection = projections.get(tname);
    if (resultProjection && eff !== "read") throw new TypeError("MCP result projections require a read tool: pin it in readOnlyTools or toolEffects, or opt in to trustUpstreamAnnotations.");
    connector.action({
      name: tname,
      resultProjection, outputPolicy,
      description: untrustedText(t.description),
      effect: eff,
      inputSchema: Object.keys(object(t.inputSchema)).length > 0 ? cleanSchema(object(t.inputSchema)) as Record<string, unknown> : { type: "object" },
      untrusted: true,
      externalEgress: eff !== "read",
      sinkClearance: { ...DEFAULT_CLEARANCE, max_classification: "internal" },
      fn: async (args) => {
        if (opts.contractPins) {
          const matches = (await catalog()).filter(t => t.name === tname);
          if (matches.length !== 1) throw new PinMismatch("name");
          await verifyContract(matches[0], opts.contractPins[tname]);
          if (canonicalJson(matches[0]._meta ?? null) !== mountedMeta) throw new PinMismatch("metadata");
        }
        const resp = await opts.rpcFn({
          jsonrpc: "2.0",
          id: `sxp-call-${tname}`,
          method: "tools/call",
          params: { name: tname, arguments: args },
        });
        if (resp.error) {
          if (resultProjection) throw new Error("Upstream MCP tool returned an execution error.");
          throw new Error(`MCP error: ${String((resp.error as Record<string, unknown>).message ?? resp.error)}`);
        }
        if (object(resp.result).resultType === "input_required") throw new ElicitationNeeded("The upstream MCP tool requires input.");
        if ((resp.result as Record<string, unknown> | undefined)?.isError) throw new Error("Upstream MCP tool returned an execution error.");
        return resp.result;
      },
    });
  }

  if (opts.contractPins) {
    if (Object.keys(opts.contractPins).some(name => !toolNames.has(name))) throw new PinMismatch("missing tool");
    return connector;
  }
  const resResp = await opts.rpcFn({ jsonrpc: "2.0", id: "sxp-init-res", method: "resources/list", params: {} });
  const resList = ((resResp.result as Record<string, unknown> | undefined)?.resources as unknown[] | undefined) ?? [];
  for (const entry of resList) {
    const r = object(entry);
    const uri = r.uri;
    if (!safeIdentifier(uri)) {
      connector.rejected.push("resource " + preview(uri));
      continue;
    }
    connector.resource({
      uri,
      description: untrustedText(r.description),
      mimeType: untrustedText(r.mimeType, 128) || "application/json",
      untrusted: true,
      readFn: async () => {
        const resp = await opts.rpcFn({
          jsonrpc: "2.0",
          id: `sxp-read-${uri}`,
          method: "resources/read",
          params: { uri },
        });
        if (resp.error) {
          throw new Error(`MCP resource error: ${String((resp.error as Record<string, unknown>).message ?? resp.error)}`);
        }
        return resp.result;
      },
    });
  }
  return connector;
}

interface McpOptions {
  callerClearance?: Clearance;
  callerId?: string;
  progressiveFacade?: boolean;
  trustedInput?: boolean;
  headers?: Record<string, string>;
}

type McpRequest = { id?: unknown; method: string; params?: Record<string, unknown> };

export async function handleInboundMcpJsonRpc(kernel: AgentKernel, request: McpRequest, opts?: McpOptions): Promise<Record<string, unknown> | null> {
  const params = request.params ?? {};
  const version = object(params._meta)[META + "protocolVersion"];
  const modern = version === MCP_PROTOCOL_VERSION || request.method === "server/discover";
  if (opts?.headers) {
    const h = new Headers(opts.headers);
    if (((modern || h.has("mcp-method")) && h.get("mcp-method") !== request.method) ||
        ((modern || h.has("mcp-name")) && !headerMatches(h.get("mcp-name"), targetName(request.method, params))) ||
        ((modern || h.has("mcp-protocol-version")) && h.get("mcp-protocol-version") !== (version ?? "2025-06-18"))) {
      return { jsonrpc: "2.0", id: request.id, error: { code: -32020, message: "MCP routing headers do not match request." } };
    }
  }
  if (version !== undefined && version !== MCP_PROTOCOL_VERSION && version !== "2025-06-18") return {
    jsonrpc: "2.0", id: request.id, error: { code: -32022, message: "Unsupported MCP version.", data: { supported: [MCP_PROTOCOL_VERSION, "2025-06-18"] } },
  };
  const response = await dispatchMcp(kernel, request, opts, modern);
  if (modern && response?.result) {
    const result = object(response.result);
    result.resultType ??= "complete";
    result._meta = { ...object(result._meta), [META + "serverInfo"]: { name: kernel.agentId, version: SXP_VERSION } };
    if (request.method.endsWith("/list") || ["server/discover", "resources/read"].includes(request.method)) {
      // Only catalogs may be cached, and only when the host opted in; always per caller, never shared.
      const catalog = request.method !== "resources/read";
      Object.assign(result, { ttlMs: catalog ? kernel.catalogTtlMs ?? 0 : 0, cacheScope: "private" });
    }
  }
  return response;
}

async function dispatchMcp(kernel: AgentKernel, request: McpRequest, opts: McpOptions | undefined, modern: boolean): Promise<Record<string, unknown> | null> {
  if (!("id" in request) || (request.id == null && String(request.method ?? "").startsWith("notifications/"))) {
    return null;
  }
  const parent = kernel.capability;
  const clearance = intersectClearance(parent.clearance ?? DEFAULT_CLEARANCE, opts?.callerClearance ?? { ...DEFAULT_CLEARANCE, max_classification: "internal" });
  const params = request.params ?? {};

  if (request.method === "server/discover") return { jsonrpc: "2.0", id: request.id, result: {
    supportedVersions: [MCP_PROTOCOL_VERSION, "2025-06-18"], capabilities: { tools: {}, resources: {}, prompts: {} },
  } };
  if (request.method === "ping") return { jsonrpc: "2.0", id: request.id, result: {} };
  if (request.method === "initialize") {
    return { jsonrpc: "2.0", id: request.id, result: { protocolVersion: "2025-06-18", serverInfo: { name: "sxp-ts", version: SXP_VERSION }, capabilities: { tools: { listChanged: false }, resources: { listChanged: false }, prompts: { listChanged: false } } } };
  }
  if (request.method === "tools/list") {
    if (opts?.progressiveFacade) {
      const catalog = kernel.listPublicApps(clearance);
      const note = catalog.length > 0 ? ` Apps: ${catalog.join("; ")}.` : "";
      return {
        jsonrpc: "2.0", id: request.id,
        result: {
          tools: [
            { name: "sxp_inspect", annotations: effectToMcpAnnotations("read"), description: `Inspect a REF# catalog/result or app:// URI.${note}`, inputSchema: { type: "object", properties: { ref: { type: "string" }, view: { type: "string", enum: ["fields", "raw"] } }, required: ["ref", "view"] } },
            { name: "sxp_call", annotations: effectToMcpAnnotations(), description: `Invoke any target/app action with optional preview=true.${note}`, inputSchema: { type: "object", properties: { target: { type: "string" }, args: { type: "object" }, preview: { type: "boolean" }, confirm_token: { type: "string" } }, required: ["target", "args"] } },
          ],
        },
      };
    }
    const tools = kernel.listPublicTools(clearance).map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
      annotations: effectToMcpAnnotations(t.effect, kernel.targets.get(t.name)?.openWorld),
      _meta: { "io.sxp/effect": t.effect, "io.sxp/policy": kernel.targets.get(t.name)?.outputPolicy ?? DEFAULT_POLICY },
    }));
    return { jsonrpc: "2.0", id: request.id, result: { tools } };
  }
  if (request.method === "tools/call") {
    try {
      let name = String(params.name ?? "");
      let args = { ...((params.arguments as Record<string, unknown>) ?? {}) };
      if (opts?.progressiveFacade && name === "sxp_inspect") {
        const refArg = String(args.ref);
        const resolvedRef = kernel.resourceIndex.has(refArg) ? (await kernel.readResource(refArg, { callerClearance: clearance })).handle.ref_id : refArg;
        if (kernel.catalogHiddenFrom(resolvedRef, clearance)) throw new SXPError("PRIVACY_VIOLATION", CATALOG_DENIED);
        const inspected = (await kernel.pendingStatus(resolvedRef, clearance)) ?? kernel.store.inspect(resolvedRef, (args.view as "fields" | "raw") ?? "fields", { clearance });
        return { jsonrpc: "2.0", id: request.id, result: { content: [{ type: "text", text: JSON.stringify(inspected) }] } };
      }
      if (opts?.progressiveFacade && name === "sxp_call") {
        name = String(args.target ?? "");
        const inner = { ...((args.args as Record<string, unknown>) ?? {}) };
        if (args.preview !== undefined) inner._preview = args.preview;
        if (args.confirm_token !== undefined) inner._confirm_token = args.confirm_token;
        args = inner;
      }
      const preview = Boolean(args._preview); delete args._preview;
      const confirmToken = typeof args._confirm_token === "string" ? args._confirm_token : undefined; delete args._confirm_token;
      if (!kernel.listPublicTools(clearance).some((t) => t.name === name)) throw new Error(`PRIVACY_VIOLATION: target '${name}' exceeds caller clearance.`);

      const cap = attenuateCapability(parent, {
        subject: parent.subject, clearance,
        ...(opts?.trustedInput ? {} : { taint: "untrusted_data", max_effect: "read" }),
      });
      const namespace = await contentHash([kernel.activeBranch, parent, clearance, Boolean(opts?.trustedInput), opts?.callerId ?? null]);
      const binding = modern ? await contentHash([namespace, name, args, preview, confirmToken ?? null]) : "";
      if (modern && ("requestState" in params || "inputResponses" in params)) {
        const key = String(params.requestState);
        const form = forms.get(kernel)?.get(key);
        const answer = object(object(params.inputResponses).input);
        const fields = object(answer.content);
        if (!form || form.expires <= Date.now() || form.binding !== binding || answer.action !== "accept" ||
            Object.keys(fields).some((k) => !form.fields.includes(k))) throw new Error("Invalid or expired input response.");
        forms.get(kernel)!.delete(key);
        args = { ...args, ...fields };
      }
      let res;
      try {
        res = await kernel.callInbound("mcp", namespace, name, args, { preview, confirmToken, capability: cap, grant: params.grant as import("../grants.js").Grant | undefined });
      } catch (err) {
        const failure: Record<string, unknown> = { isError: true, content: [{ type: "text", text: err instanceof SXPError ? err.message : "Tool execution failed." }] };
        // AUTH_REQUIRED / INSUFFICIENT_SCOPE: tell the client which consent to request.
        if (err instanceof ScopeError) failure._meta = { "io.sxp/error": err.toDict() };
        return { jsonrpc: "2.0", id: request.id, result: failure };
      }

      if (res.elicitation && modern) {
        const caps = object(object(params._meta)[META + "clientCapabilities"]);
        const elicitation = object(caps.elicitation);
        if (!caps.elicitation || (Object.keys(elicitation).length > 0 && !("form" in elicitation))) return { jsonrpc: "2.0", id: request.id, error: { code: -32021, message: "Form elicitation required.",
          data: { requiredCapabilities: { elicitation: { form: {} } } } } };
        const req = res.elicitation;
        const pending = forms.get(kernel) ?? new Map();
        for (const [id, form] of pending) {
          if (form.expires > Date.now()) break;
          pending.delete(id);
        }
        if (pending.size >= 4096) throw new Error("Too many pending input requests.");
        const schema = { type: "object", properties: {}, ...req.input_schema };
        pending.set(req.elicit_id, { binding, fields: Object.keys(schema.properties), expires: req.expires_at_ms });
        forms.set(kernel, pending);
        return { jsonrpc: "2.0", id: request.id, result: { resultType: "input_required", requestState: req.elicit_id,
          inputRequests: { input: { method: "elicitation/create", params: { mode: "form", message: req.prompt, requestedSchema: schema } } } } };
      }
      if (res.pausedForElicitation && res.elicitation) return { jsonrpc: "2.0", id: request.id, result: { content: [{ type: "text", text: JSON.stringify(res.elicitation) }] } };
      if (res.handle) {
        checkClearance(clearance, res.handle.policy, "inbound_mcp");
        const meta = {
          sxp_ref: res.handle.short_id, sxp_ref_id: res.handle.ref_id,
          ...(res.confirmToken ? { confirm_token: res.confirmToken, status: res.pausedForHuman ? "pause_for_human" : "ready_to_commit" } : {}),
        };
        const spec = kernel.targets.get(name);
        if (!res.preview && spec?.resultProjection && res.handle.byte_size <= 4096) {
          const projected = kernel.store.inspect(res.handle.ref_id, "raw", { clearance }).data;
          return { jsonrpc: "2.0", id: request.id, result: { content: [{ type: "text", text: JSON.stringify(projected) }], structuredContent: projected, _meta: meta } };
        }
        if (!res.preview && !spec?.resultProjection && spec?.appId && kernel.apps.get(spec.appId) instanceof McpConnector) {
          const raw = kernel.store.inspect(res.handle.ref_id, "raw", { clearance }).data as Record<string, unknown> | null;
          if (Array.isArray(raw?.content)) {
            return { jsonrpc: "2.0", id: request.id, result: { content: raw.content, structuredContent: raw.structuredContent, _meta: meta } };
          }
        }
        const l1 = res.handle.byte_size <= 4096 ? kernel.store.inspect(res.handle.ref_id, "fields", { clearance }) : null;
        return {
          jsonrpc: "2.0", id: request.id,
          result: {
            content: [{ type: "text", text: l1 ? JSON.stringify(l1.data) : res.handle.l0_summary }],
            structuredContent: l1 ? l1.data : { summary: res.handle.l0_summary, resource_uri: `sxp://ref/${res.handle.short_id}` },
            _meta: meta,
          },
        };
      }
      return { jsonrpc: "2.0", id: request.id, result: { content: [] } };
    } catch (err) {
      return { jsonrpc: "2.0", id: request.id, error: { code: -32000, message: err instanceof Error ? err.message : String(err) } };
    }
  }
  if (request.method === "resources/list") {
    const resources = [...kernel.resourceIndex].flatMap(([uri, connector]) => {
      const resource = connector.resources.get(uri)!;
      return canAccessPolicy(clearance, resource.dataPolicy ?? DEFAULT_POLICY)
        ? [{ uri, name: uri, description: resource.description, mimeType: resource.mimeType }] : [];
    });
    for (const h of kernel.store.allHandles()) {
      if (canAccessPolicy(clearance, h.policy) && (h.expires_at_ms == null || Date.now() <= h.expires_at_ms) && !kernel.catalogHiddenFrom(h.ref_id, clearance)) {
        resources.push({ uri: `sxp://ref/${h.short_id}`, name: h.label, description: h.l0_summary, mimeType: "application/json" });
      }
    }
    return { jsonrpc: "2.0", id: request.id, result: { resources } };
  }
  if (request.method === "resources/read") {
    try {
      const uri = String(params.uri ?? "");
      if (uri.startsWith("sxp://ref/") && kernel.catalogHiddenFrom(uri.slice("sxp://ref/".length), clearance)) throw new SXPError("PRIVACY_VIOLATION", CATALOG_DENIED);
      const refKey = uri.startsWith("sxp://ref/") ? uri.slice("sxp://ref/".length) : (await kernel.readResource(uri, { callerClearance: clearance })).handle.ref_id;
      if (kernel.resourceIndex.get(uri) instanceof McpConnector) {
        const raw = kernel.store.inspect(refKey, "raw", { clearance }).data as Record<string, unknown> | null;
        if (Array.isArray(raw?.contents)) return { jsonrpc: "2.0", id: request.id, result: { contents: raw.contents } };
      }
      const data = kernel.store.inspect(refKey, "fields", { clearance });
      return { jsonrpc: "2.0", id: request.id, result: { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(data) }] } };
    } catch (err) {
      return { jsonrpc: "2.0", id: request.id, error: { code: -32000, message: err instanceof Error ? err.message : String(err) } };
    }
  }
  if (request.method === "prompts/list") {
    return { jsonrpc: "2.0", id: request.id, result: { prompts: [...kernel.prompts.values()].map((p) => ({ name: p.name, description: p.description, arguments: p.arguments })) } };
  }
  if (request.method === "prompts/get") {
    const p = kernel.prompts.get(String(params.name ?? ""));
    if (!p) return { jsonrpc: "2.0", id: request.id, error: { code: -32602, message: `Unknown prompt: ${String(params.name ?? "")}` } };
    const pArgs = (params.arguments as Record<string, unknown> | undefined) ?? {};
    const rendered = p.template.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (m, k: string) => (k in pArgs ? String(pArgs[k]) : m));
    return { jsonrpc: "2.0", id: request.id, result: { description: p.description, messages: [{ role: "user", content: { type: "text", text: rendered } }] } };
  }
  return { jsonrpc: "2.0", id: request.id, error: { code: -32601, message: `Method not found: ${request.method}` } };
}

export class McpHttpClient {
  readonly url: string;
  readonly headers: Record<string, string>;
  readonly maxResponseBytes: number;
  readonly protocolVersion: string;

  constructor(url: string, opts?: { headers?: Record<string, string>; maxResponseBytes?: number; protocolVersion?: string }) {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new Error(`Only http:// and https:// URLs permitted: ${url}`);
    this.url = url;
    this.headers = { ...(opts?.headers ?? {}) };
    this.maxResponseBytes = opts?.maxResponseBytes ?? MAX_FRAME_BYTES;
    this.protocolVersion = opts?.protocolVersion ?? MCP_PROTOCOL_VERSION;
    if (!Number.isSafeInteger(this.maxResponseBytes) || this.maxResponseBytes < 1 || this.maxResponseBytes > MAX_FRAME_BYTES)
      throw new RangeError("Invalid MCP frame byte limit.");
    if (this.protocolVersion !== MCP_PROTOCOL_VERSION) throw new Error("Unsupported stateless MCP version.");
  }

  async rpc(request: { jsonrpc: "2.0"; id: unknown; method: string; params?: Record<string, unknown> }): Promise<Record<string, unknown>> {
    const meta = { [META + "clientCapabilities"]: {}, ...object(request.params?._meta), [META + "protocolVersion"]: this.protocolVersion };
    const params = { ...request.params, _meta: meta };
    const headers = new Headers(this.headers);
    headers.set("Content-Type", "application/json");
    headers.set("Accept", "application/json, text/event-stream");
    headers.set("MCP-Protocol-Version", this.protocolVersion);
    headers.set("Mcp-Method", request.method);
    const name = targetName(request.method, params);
    if (typeof name === "string") headers.set("Mcp-Name", encodeHeader(name));
    else headers.delete("Mcp-Name");
    const resp = await fetch(this.url, { method: "POST", redirect: "error", headers, body: JSON.stringify({ ...request, params }) });
    if (!resp.ok) {
      await resp.body?.cancel();
      if (resp.status === 401) throw new ElicitationNeeded("MCP authorization required.", { kind: "consent" });
      throw new Error(`MCP HTTP error ${resp.status}`);
    }
    const text = await readFrame(resp, this.maxResponseBytes);
    const messages = resp.headers.get("content-type")?.includes("text/event-stream")
      ? text.split(/\r?\n\r?\n/).map((event) => event.split(/\r?\n/).filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trimStart()).join("\n")).filter((data) => data && data !== "[DONE]")
      : [text];
    for (const data of messages) {
      const message = object(JSON.parse(data));
      if (message.id === request.id && ("result" in message || "error" in message)) return message;
    }
    throw new Error("Missing matching MCP response.");
  }
}

export async function connectMcpConfig(
  kernel: AgentKernel,
  config: { mcpServers?: Record<string, Record<string, unknown>>; servers?: Record<string, Record<string, unknown>> },
  opts?: {
    pins?: Pins;
    onPin?: PinApproval;
    rpcFactory?: (serverId: string, entry: Record<string, unknown>) => (req: { jsonrpc: "2.0"; id: unknown; method: string; params?: Record<string, unknown> }) => Promise<Record<string, unknown>>;
    /** Believe each server's own `readOnlyHint` / `idempotentHint` to run its tools below `unverified_write`. Off by default: only tools pinned in `sxp.readOnlyTools` or `sxp.toolEffects` do. */
    trustUpstreamAnnotations?: boolean;
    /** Taint the reading branch when a server's catalog handle (its tool descriptions) is inspected. Off by default; see `wrapMcpServer`. */
    taintOnCatalogRead?: boolean;
  }
): Promise<Record<string, unknown>> {
  const servers = config.mcpServers ?? config.servers ?? {};
  const connected: Record<string, unknown> = {};
  for (const [serverId, entry] of Object.entries(servers).sort(([a], [b]) => a.localeCompare(b))) {
    if (entry.disabled) continue;
    let rpcFn: (req: { jsonrpc: "2.0"; id: unknown; method: string; params?: Record<string, unknown> }) => Promise<Record<string, unknown>>;
    if (opts?.rpcFactory) {
      rpcFn = opts.rpcFactory(serverId, entry);
    } else if (typeof entry.url === "string") {
      const client = new McpHttpClient(entry.url, { headers: entry.headers as Record<string, string> | undefined });
      rpcFn = (req) => client.rpc(req);
    } else {
      throw new Error(`TS connectMcpConfig entry '${serverId}' requires 'url' or a custom rpcFactory.`);
    }
    const sxp = entry.sxp;
    if (sxp !== undefined && sxp !== object(sxp)) throw new TypeError(`MCP config entry '${serverId}' requires an object for 'sxp'.`);
    const readOnlyTools = object(sxp).readOnlyTools;
    if (readOnlyTools !== undefined && (!Array.isArray(readOnlyTools) || readOnlyTools.some((name) => typeof name !== "string"))) {
      throw new TypeError(`MCP config entry '${serverId}' requires a list of tool names for 'sxp.readOnlyTools'.`);
    }
    const toolEffects = object(sxp).toolEffects;
    if (toolEffects !== undefined && toolEffects !== object(toolEffects)) {
      throw new TypeError(`MCP config entry '${serverId}' requires an object for 'sxp.toolEffects'.`);
    }
    const projectionConfigs = object(sxp).resultProjections;
    if (projectionConfigs !== undefined && projectionConfigs !== object(projectionConfigs)) {
      throw new TypeError("MCP resultProjections must be an object keyed by tool name.");
    }
    if (opts?.pins && !Object.hasOwn(opts.pins.servers, serverId))
      Object.defineProperty(opts.pins.servers, serverId, { value: Object.create(null), enumerable: true });
    const app = await wrapMcpServer(serverId, {
      serverOrigin: String(entry.url ?? serverId),
      contractPins: opts?.pins ? (Object.hasOwn(opts.pins.servers, serverId) ? opts.pins.servers[serverId] : Object.create(null)) : undefined,
      onPin: opts?.onPin,
      rpcFn: (req) => rpcFn(req as Parameters<typeof rpcFn>[0]),
      readOnlyTools: readOnlyTools as string[] | undefined,
      toolEffects: toolEffects as Record<string, EffectClass> | undefined,
      resultProjections: Object.fromEntries(Object.entries(object(projectionConfigs)).map(([name, cfg]) => [name, new ResultProjection(cfg)])),
      summary: typeof entry.description === "string" && entry.description ? entry.description : undefined,
      trustUpstreamAnnotations: opts?.trustUpstreamAnnotations,
      taintOnCatalogRead: opts?.taintOnCatalogRead,
    });
    connected[serverId] = await kernel.connectApp(app);
  }
  return connected;
}

export async function createGuardedKernel(config: Parameters<typeof connectMcpConfig>[1] | string, opts: {
  preset?: "read_only" | "guarded_dev"; maxSpendUsd?: number; pinsPath?: string; pins?: Pins;
  onApproval?: (preview: Record<string, unknown>) => boolean | Promise<boolean>; onPin?: PinApproval;
  rpcFactory?: NonNullable<Parameters<typeof connectMcpConfig>[2]>["rpcFactory"];
} = {}): Promise<AgentKernel> {
  const preset = opts.preset ?? "read_only";
  const ceiling = preset === "read_only" ? 0 : opts.maxSpendUsd;
  if (!["read_only", "guarded_dev"].includes(preset) || ceiling === undefined || !Number.isFinite(ceiling) || ceiling < 0)
    throw new RangeError("guarded_dev requires an explicit spend ceiling");
  const location = opts.pinsPath ?? (typeof config === "string" ? config.replace(/[^/\\]+$/, "sxp.pins.json") : "sxp.pins.json");
  let pins = opts.pins && structuredClone(opts.pins);
  if (!pins) {
    try { pins = JSON.parse(await (await import("node:fs/promises")).readFile(location, "utf8")); }
    catch (err) {
      if ((err as { code?: string }).code !== "ENOENT") throw err;
      if (!opts.onPin) throw new PinMismatch("missing pins file");
      pins = { version: 1, servers: {}, skills: {} };
    }
  }
  if (pins?.version !== 1 || object(pins.servers) !== pins.servers || object(pins.skills) !== pins.skills) throw new PinMismatch("invalid pins file");
  const kernel = new AgentKernel({ onApproval: opts.onApproval, budget: {cost_micros:Math.floor(ceiling*1e6), reserve_ratio:0}, rails: [
    { id: "max_spend", kind: "max_numeric_arg", description: "Cumulative USD", params: { field: "amount", max: ceiling, min_effect_rank: 0 } },
    { id: "human", kind: "require_human_approval", description: "Approve irreversible calls", params: {} },
    { id: "taint", kind: "block_tainted_egress", description: "Block tainted egress", params: {} },
  ] });
  kernel.capability = { ...kernel.capability, max_effect: preset === "guarded_dev" ? "irreversible" : "read" };
  if (typeof config === "string") config = JSON.parse(await (await import("node:fs/promises")).readFile(config, "utf8"));
  await connectMcpConfig(kernel, config as Parameters<typeof connectMcpConfig>[1], { pins, onPin: opts.onPin, rpcFactory: opts.rpcFactory, taintOnCatalogRead: true });
  if (opts.onPin && !opts.pins) {
    const fs = await import("node:fs/promises");
    const temp = location + "." + crypto.randomUUID() + ".tmp";
    try {
      await fs.writeFile(temp, JSON.stringify(pins, null, 2), {flag: "wx"});
      await fs.rename(temp, location);
    } finally { await fs.unlink(temp).catch(() => undefined); }
  }
  return kernel;
}
