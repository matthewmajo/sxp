import { AppConnector } from "../apps.js";
import type { TargetConfig } from "../kernel.js";
import type { Clearance, EffectClass } from "../types.js";

/** Safe verbs read, PUT is retry-safe, DELETE cannot be taken back, anything else is an unverified write. */
function effectForMethod(method: string): EffectClass {
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return "read";
  if (method === "PUT") return "idempotent";
  if (method === "DELETE") return "irreversible";
  return "unverified_write";
}

export function wrapHttpEndpoint(
  name: string,
  httpCallFn: (args: Record<string, unknown>) => unknown | Promise<unknown>,
  opts: { originUrl: string; method?: string; description?: string; sinkClearance?: Clearance }
): TargetConfig {
  const m = (opts.method ?? "GET").toUpperCase();
  const effect = effectForMethod(m);
  return {
    name,
    effect,
    untrusted: true,
    externalEgress: true,
    description: opts.description ?? `HTTP ${m} ${opts.originUrl}`,
    sinkClearance: opts.sinkClearance ?? { max_classification: "public", allowed_residencies: ["*"], allowed_purposes: ["*"] },
    fn: (args) => httpCallFn(args),
  };
}

export function wrapOpenApiSpec(
  appId: string,
  spec: Record<string, unknown>,
  callFn: (method: string, path: string, args: Record<string, unknown>) => unknown | Promise<unknown>,
  opts?: { summary?: string }
): AppConnector {
  const info = (spec.info as Record<string, unknown> | undefined) ?? {};
  const connector = new AppConnector(appId, {
    summary: opts?.summary ?? String(info.title ?? `OpenAPI app '${appId}'`),
    version: String(info.version ?? "0.1.0"),
    untrusted: true,
  });

  const paths = (spec.paths as Record<string, Record<string, unknown>> | undefined) ?? {};
  for (const [pathStr, methods] of Object.entries(paths)) {
    if (!methods || typeof methods !== "object") continue;
    for (const [httpMethod, opRaw] of Object.entries(methods)) {
      const m = httpMethod.toUpperCase();
      if (!["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"].includes(m)) continue;
      if (!opRaw || typeof opRaw !== "object") continue;
      const op = opRaw as Record<string, unknown>;
      const opId = String(op.operationId ?? `${m.toLowerCase()}_${pathStr.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "")}`);
      const eff = effectForMethod(m);
      connector.action({
        name: opId,
        effect: eff,
        untrusted: true,
        description: String(op.summary ?? op.description ?? `${m} ${pathStr}`),
        fn: (args) => callFn(m, pathStr, args),
      });
    }
  }
  return connector;
}
