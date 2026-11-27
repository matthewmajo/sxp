import type { AgentKernel } from "../kernel.js";
import { canAccessPolicy, checkClearance } from "../privacy.js";
import type { Clearance } from "../types.js";

export async function handleInboundMcpJsonRpc(
  kernel: AgentKernel,
  request: { id?: unknown; method: string; params?: Record<string, unknown> },
  opts?: { callerClearance?: Clearance; progressiveFacade?: boolean }
): Promise<Record<string, unknown>> {
  const clearance: Clearance = opts?.callerClearance ?? { max_classification: "internal", allowed_residencies: ["*"], allowed_purposes: ["*"] };
  const params = request.params ?? {};

  if (request.method === "initialize") {
    return { jsonrpc: "2.0", id: request.id, result: { protocolVersion: "2025-06-18", serverInfo: { name: "sxp-ts", version: "0.5.1" }, capabilities: { tools: {}, resources: { subscribe: true }, prompts: {} } } };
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
    return { jsonrpc: "2.0", id: request.id, result: { tools: kernel.listPublicTools(clearance) } };
  }
  if (request.method === "tools/call") {
    try {
      let name = String(params.name ?? "");
      let args = { ...((params.arguments as Record<string, unknown>) ?? {}) };
      if (name === "sxp_inspect") {
        const inspected = kernel.store.inspect(String(args.ref), (args.view as "fields" | "raw") ?? "fields", { clearance });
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
      const res = await kernel.call(name, args, { preview, confirmToken });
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
  return { jsonrpc: "2.0", id: request.id, error: { code: -32601, message: `Method not found: ${request.method}` } };
}
