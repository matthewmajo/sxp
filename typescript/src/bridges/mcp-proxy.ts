import { sha256Hex } from "../canonical.js";
import type { AgentKernel } from "../kernel.js";
import { MAX_FRAME_BYTES, readFrame } from "../transport.js";
import { OutcomeUncertainError, ScopeError, SXPError, type Clearance } from "../types.js";
import { handleInboundMcpJsonRpc } from "./mcp.js";

export interface McpGuardOptions {
  /** Every request must carry `Authorization: Bearer <bearerToken>`. */
  bearerToken?: string;
  resourceMetadata?: string;
  /** Serve without a token. Loopback is not a credential: the kernel holds the credentials of the servers behind it. */
  allowUnauthenticated?: boolean;
  /** Browser origins allowed to call the endpoint. A request carrying any other `Origin` is refused. */
  allowedOrigins?: string[];
  /** Host names (or `name:port`) the endpoint answers to, besides loopback. Guards against DNS rebinding. */
  allowedHosts?: string[];
  /** Clearance of the callers; intersected with the kernel's own. */
  callerClearance?: Clearance;
  /** Offer `sxp_inspect` / `sxp_call` instead of every upstream tool (default true). */
  progressiveFacade?: boolean;
  /** The operator vouches for the arguments. Unset (the default) treats every caller as tainted and read-only. */
  trustedInput?: boolean;
  /** Request and response frame limit in bytes. */
  maxFrameBytes?: number;
  /** Only answer at this path (default: any path the host router sends here). */
  path?: string;
}

export interface McpGuardHandler {
  (req: Request): Promise<Response>;
  /**
   * Refuse new requests, wait up to `graceMs` (default 5000) for the one in flight, then cancel what is still pending.
   * A call stuck on a hung upstream cannot hold shutdown hostage; give your `rpcFn` an `AbortSignal.timeout` so it also
   * stops. Safe to call twice.
   */
  close(opts?: { graceMs?: number }): Promise<void>;
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);
const CALLER_ID = "mcp-http";

function rpcError(id: unknown, code: number, message: string, data?: object): Record<string, unknown> {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message, ...(data ? {data} : {}) } };
}

function hostnameOf(host: string): string {
  return host.startsWith("[") ? host.slice(0, host.indexOf("]") + 1) : host.split(":")[0];
}

/** Compare secrets without leaking where they differ: digests have equal length, so the loop never exits early. */
async function sameSecret(a: string, b: string): Promise<boolean> {
  const [x, y] = await Promise.all([sha256Hex(a), sha256Hex(b)]);
  let diff = x.length ^ y.length;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

/**
 * A fetch-style MCP front door for a guarded kernel: MCP in, SXP rails, MCP out. POST only, authenticated, origin and
 * host checked, and bounded in both directions. One handler is one security domain: every caller shares the kernel, so
 * one taint state, one spend ledger and one handle store. Run one per agent session or tenant.
 */
export function createMcpGuardHandler(kernel: AgentKernel | {teardown(): unknown}, opts: McpGuardOptions = {},
  dispatch?: (message: {id?: unknown; method: string; params?: Record<string, unknown>}, req: Request) => Promise<Record<string, unknown> | null>): McpGuardHandler {
  if (opts.resourceMetadata && !/^https:\/\/[^"\\\s]+$/.test(opts.resourceMetadata)) throw Error("Invalid resource metadata URL");
  const limit = opts.maxFrameBytes ?? MAX_FRAME_BYTES;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_FRAME_BYTES) throw new RangeError("Invalid frame limit.");
  const token = opts.bearerToken;
  if (token === "" || (token === undefined && !opts.allowUnauthenticated)) {
    throw new Error("Provide a bearer token or explicitly allow unauthenticated requests.");
  }
  if (opts.path !== undefined && (!opts.path.startsWith("/") || /[\x00-\x20]/.test(opts.path))) throw new Error("Invalid endpoint path.");
  const origins = new Set(opts.allowedOrigins ?? []);
  const hosts = new Set((opts.allowedHosts ?? []).map((host) => host.toLowerCase()));
  const expected = token === undefined ? undefined : `Bearer ${token}`;
  let closed = false;
  let queue: Promise<unknown> = Promise.resolve();

  const reply = (status: number, body?: unknown, extra: Record<string, string> = {}): Response => new Response(
    body === undefined ? null : typeof body === "string" ? body : JSON.stringify(body),
    { status, headers: { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff", ...extra } },
  );
  const refuse = (status: number, reason: string, extra?: Record<string, string>): Response => reply(status, { error: reason }, extra);

  const handler = async (req: Request): Promise<Response> => {
    let requestId: unknown = null;
    try {
      if (req.method !== "POST") {
        await req.body?.cancel();
        return refuse(405, "Method not allowed.", { allow: "POST" });
      }
      const url = new URL(req.url);
      if (opts.path !== undefined && url.pathname !== opts.path) return refuse(404, "Not found.");
      const host = (req.headers.get("host") ?? url.host).toLowerCase();
      if (!LOOPBACK.has(hostnameOf(host)) && !hosts.has(host) && !hosts.has(hostnameOf(host))) return refuse(403, "Host not allowed."); // DNS rebinding
      const origin = req.headers.get("origin");
      if (origin !== null && !origins.has(origin)) return refuse(403, "Origin not allowed."); // a browser page, not an MCP client
      if (expected !== undefined && !(await sameSecret(req.headers.get("authorization") ?? "", expected))) {
        return refuse(401, "Unauthorized.", { "www-authenticate": opts.resourceMetadata ? `Bearer resource_metadata="${opts.resourceMetadata}"` : "Bearer" });
      }
      if (req.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") return refuse(415, "Content-Type must be application/json.");

      let text: string;
      try {
        text = await readFrame(req, limit);
      } catch (err) {
        if (err instanceof SXPError && err.code === "FRAME_TOO_LARGE") return refuse(413, "Request exceeds the frame limit.");
        if (err instanceof SXPError) return refuse(400, "A request body is required.");
        return reply(200, rpcError(null, -32700, "Parse error")); // not valid UTF-8
      }
      if (text.length === 0) return refuse(400, "An empty request body.");
      let request: unknown;
      try {
        request = JSON.parse(text);
      } catch {
        return reply(200, rpcError(null, -32700, "Parse error"));
      }
      const message = request !== null && typeof request === "object" && !Array.isArray(request) ? request as Record<string, unknown> : undefined;
      if (!message || typeof message.method !== "string") return reply(200, rpcError(null, -32600, "Invalid Request"));

      requestId = message.id;
      // The kernel is single threaded by design: one request at a time.
      const run = queue.then(async () => {
        if (closed) return rpcError(message.id, -32000, "The proxy is closed.");
        if (dispatch) return dispatch(message as {method: string}, req);
        return handleInboundMcpJsonRpc(kernel as AgentKernel, message as { id?: unknown; method: string; params?: Record<string, unknown> }, {
          callerClearance: opts.callerClearance,
          callerId: CALLER_ID,
          progressiveFacade: opts.progressiveFacade ?? true,
          trustedInput: opts.trustedInput ?? false,
          headers: Object.fromEntries(req.headers),
        });
      });
      queue = run.catch(() => undefined);
      const response = await run;
      if (response === null) return reply(202);
      let body = JSON.stringify(response);
      if (new TextEncoder().encode(body).byteLength > limit) body = JSON.stringify(rpcError(message.id, -32603, "Response exceeds the frame limit."));
      return reply(200, body);
    } catch (err) {
      if (err instanceof ScopeError) {
        const attrs = [];
        if (opts.resourceMetadata) attrs.push('resource_metadata="' + opts.resourceMetadata + '"');
        const scopes = err.requiredScopes.filter(s => /^[A-Za-z0-9:._/-]+$/.test(s));
        if (scopes.length) attrs.push('scope="' + scopes.join(" ") + '"');
        if (err.code === "INSUFFICIENT_SCOPE") attrs.push('error="insufficient_scope"');
        return refuse(err.code === "AUTH_REQUIRED" ? 401 : 403, err.code, {"www-authenticate": "Bearer " + attrs.join(", ")});
      }
      if (err instanceof SXPError) return reply(200, rpcError(requestId, -32000, err.code,
        err instanceof OutcomeUncertainError ? {receipt: err.receipt} : undefined));
      return refuse(500, "Internal error.");
    }
  };

  return Object.assign(handler, {
    async close(closeOpts?: { graceMs?: number }): Promise<void> {
      if (closed) return;
      closed = true; // new requests are refused from here on
      let timer: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([queue, new Promise((resolve) => { timer = setTimeout(resolve, closeOpts?.graceMs ?? 5000); })]);
      clearTimeout(timer);
      kernel.teardown();
    },
  });
}
