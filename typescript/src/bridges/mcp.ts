import { AppConnector } from "../apps.js";
import type { AgentKernel } from "../kernel.js";
import { canAccessPolicy, checkClearance } from "../privacy.js";
import type { Clearance, EffectClass } from "../types.js";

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

export function effectToMcpAnnotations(effect: EffectClass): Record<string, boolean> {
  if (effect === "read") {
    return { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  }
  if (effect === "idempotent") {
    return { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  }
  if (effect === "irreversible") {
    return { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true };
  }
  return { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false };
}

export async function wrapMcpServer(
  appId: string,
  opts: {
    serverOrigin: string;
    rpcFn: (req: Record<string, unknown>) => Record<string, unknown> | Promise<Record<string, unknown>>;
    mutatingTools?: string[];
    summary?: string;
  }
): Promise<AppConnector> {
  const mutSet = new Set(opts.mutatingTools ?? []);
  const connector = new AppConnector(appId, {
    summary: opts.summary ?? `Bridged MCP server at ${opts.serverOrigin}`,
    untrusted: true,
  });

  const toolsResp = await opts.rpcFn({ jsonrpc: "2.0", id: "sxp-init-tools", method: "tools/list", params: {} });
  const toolsList = ((toolsResp.result as Record<string, unknown> | undefined)?.tools as Array<Record<string, unknown>> | undefined) ?? [];
  for (const t of toolsList) {
    const tname = String(t.name);
    const eff = mapMcpAnnotationsToEffect(
      t.annotations as Record<string, unknown> | undefined,
      mutSet.has(tname)
    );
    connector.action({
      name: tname,
      description: String(t.description ?? ""),
      effect: eff,
      inputSchema: (t.inputSchema as Record<string, unknown> | undefined) ?? { type: "object" },
      untrusted: true,
      fn: async (args) => {
        const resp = await opts.rpcFn({
          jsonrpc: "2.0",
          id: `sxp-call-${tname}`,
          method: "tools/call",
          params: { name: tname, arguments: args },
        });
        if (resp.error) {
          throw new Error(`MCP error: ${String((resp.error as Record<string, unknown>).message ?? resp.error)}`);
        }
        return resp.result;
      },
    });
  }

  const resResp = await opts.rpcFn({ jsonrpc: "2.0", id: "sxp-init-res", method: "resources/list", params: {} });
  const resList = ((resResp.result as Record<string, unknown> | undefined)?.resources as Array<Record<string, unknown>> | undefined) ?? [];
  for (const r of resList) {
    const uri = String(r.uri);
    connector.resource({
      uri,
      description: String(r.description ?? ""),
      mimeType: String(r.mimeType ?? "application/json"),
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

export async function handleInboundMcpJsonRpc(
  kernel: AgentKernel,
  request: { id?: unknown; method: string; params?: Record<string, unknown> },
  opts?: { callerClearance?: Clearance; progressiveFacade?: boolean }
): Promise<Record<string, unknown> | null> {
  if (!("id" in request) || (request.id === undefined && String(request.method ?? "").startsWith("notifications/"))) {
    return null;
  }
  const clearance: Clearance = opts?.callerClearance ?? { max_classification: "internal", allowed_residencies: ["*"], allowed_purposes: ["*"] };
  const params = request.params ?? {};

  if (request.method === "initialize") {
    return { jsonrpc: "2.0", id: request.id, result: { protocolVersion: "2025-06-18", serverInfo: { name: "sxp-ts", version: "0.6.0" }, capabilities: { tools: { listChanged: false }, resources: { subscribe: true, listChanged: false }, prompts: { listChanged: false } } } };
  }
  if (request.method === "tools/list") {
    if (opts?.progressiveFacade) {
      const catalog = kernel.listPublicApps(clearance);
      const note = catalog.length > 0 ? ` Apps: ${catalog.join("; ")}.` : "";
      return {
        jsonrpc: "2.0", id: request.id,
        result: {
          tools: [
            { name: "sxp_inspect", description: `Inspect a REF# catalog/result or app:// URI.${note}`, inputSchema: { type: "object", properties: { ref: { type: "string" }, view: { type: "string", enum: ["fields", "raw"] } }, required: ["ref", "view"] } },
            { name: "sxp_call", description: `Invoke any target/app action with optional preview=true.${note}`, inputSchema: { type: "object", properties: { target: { type: "string" }, args: { type: "object" }, preview: { type: "boolean" }, confirm_token: { type: "string" } }, required: ["target", "args"] } },
          ],
        },
      };
    }
    const tools = kernel.listPublicTools(clearance).map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
      annotations: effectToMcpAnnotations(t.effect),
    }));
    return { jsonrpc: "2.0", id: request.id, result: { tools } };
  }
  if (request.method === "tools/call") {
    try {
      let name = String(params.name ?? "");
      let args = { ...((params.arguments as Record<string, unknown>) ?? {}) };
      if (name === "sxp_inspect") {
        const refArg = String(args.ref);
        const resolvedRef = kernel.resourceIndex.has(refArg) ? (await kernel.readResource(refArg)).handle.ref_id : refArg;
        const inspected = kernel.store.inspect(resolvedRef, (args.view as "fields" | "raw") ?? "fields", { clearance });
        return { jsonrpc: "2.0", id: request.id, result: { content: [{ type: "text", text: JSON.stringify(inspected) }] } };
      }
      if (name === "sxp_call") {
        name = String(args.target ?? "");
        const inner = { ...((args.args as Record<string, unknown>) ?? {}) };
        if (args.preview !== undefined) inner._preview = args.preview;
        if (args.confirm_token !== undefined) inner._confirm_token = args.confirm_token;
        args = inner;
      }
      const preview = Boolean(args._preview); delete args._preview;
      const confirmToken = typeof args._confirm_token === "string" ? args._confirm_token : undefined; delete args._confirm_token;
      if (!kernel.listPublicTools(clearance).some((t) => t.name === name)) throw new Error(`PRIVACY_VIOLATION: target '${name}' exceeds caller clearance.`);

      const prevBranch = kernel.activeBranch;
      if (!kernel.dag.branches.has("_mcp_inbound")) {
        kernel.branch("fork", "_mcp_inbound", "Isolated inbound MCP calls");
      } else {
        kernel.activeBranch = "_mcp_inbound";
      }
      let res;
      try {
        res = await kernel.call(name, args, { preview, confirmToken, inboundTaint: "untrusted_data" });
      } finally {
        kernel.activeBranch = prevBranch;
      }

      if (res.pausedForElicitation && res.elicitation) return { jsonrpc: "2.0", id: request.id, result: { content: [{ type: "text", text: JSON.stringify(res.elicitation) }] } };
      if (res.handle) {
        checkClearance(clearance, res.handle.policy, "inbound_mcp");
        const l1 = res.handle.byte_size <= 4096 ? kernel.store.inspect(res.handle.ref_id, "fields", { clearance }) : null;
        return {
          jsonrpc: "2.0", id: request.id,
          result: {
            content: [{ type: "text", text: l1 ? JSON.stringify(l1.data) : res.handle.l0_summary }],
            structuredContent: l1 ? l1.data : { summary: res.handle.l0_summary, resource_uri: `sxp://ref/${res.handle.short_id}` },
            sxp_ref: res.handle.short_id, sxp_ref_id: res.handle.ref_id,
            ...(res.confirmToken ? { confirm_token: res.confirmToken } : {}),
          },
        };
      }
      return { jsonrpc: "2.0", id: request.id, result: { content: [] } };
    } catch (err) {
      return { jsonrpc: "2.0", id: request.id, error: { code: -32000, message: err instanceof Error ? err.message : String(err) } };
    }
  }
  if (request.method === "resources/list") {
    const resources = kernel.store.allHandles().filter((h) => canAccessPolicy(clearance, h.policy)).map((h) => ({ uri: `sxp://ref/${h.short_id}`, name: h.label, description: h.l0_summary, mimeType: "application/json" }));
    return { jsonrpc: "2.0", id: request.id, result: { resources } };
  }
  if (request.method === "resources/read") {
    try {
      const uri = String(params.uri ?? "");
      const refKey = uri.startsWith("sxp://ref/") ? uri.slice("sxp://ref/".length) : (await kernel.readResource(uri)).handle.ref_id;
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
