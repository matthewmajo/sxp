/**
 * Native Agent-to-App Connector primitives for SXP (Scoped Execution Protocol) v0.2.
 * - Progressive App Discovery (L0/L1/L2 manifest REF handle)
 * - URI-Addressed Resources + live change notifications (AssumptionLease invalidation)
 * - Mid-call ElicitationNeeded pause for OAuth consent, 2FA, or disambiguation
 * - Edge-resolved scoped CredentialVault (secrets never enter prompts or envelopes)
 */
import { AuthRequiredError, EFFECT_RANK, InsufficientScopeError, SXPError, type CapabilityToken, type Clearance, type DataPolicy, type EffectClass } from "./types.js";
import { ResultProjection } from "./policy.js";

export class ElicitationNeeded extends Error {
  readonly kind: "disambiguate" | "consent" | "2fa" | "input";
  readonly inputSchema: Record<string, unknown>;
  constructor(
    prompt: string,
    opts?: { kind?: "disambiguate" | "consent" | "2fa" | "input"; inputSchema?: Record<string, unknown> }
  ) {
    super(prompt);
    this.kind = opts?.kind ?? "input";
    this.inputSchema = opts?.inputSchema ?? {};
  }
}

export interface AppActionConfig {
  name: string;
  fn: (args: Record<string, unknown>, credential?: unknown) => unknown | Promise<unknown>;
  description?: string;
  effect?: EffectClass;
  inputSchema?: Record<string, unknown>;
  untrusted?: boolean;
  requiresHumanApproval?: boolean;
  requiredScopes?: string[];
  stateSnapshot?: (args: Record<string, unknown>) => unknown;
  outputPolicy?: DataPolicy;
  metadataPolicy?: DataPolicy;
  sinkClearance?: Clearance;
  externalEgress?: boolean;
  resultProjection?: ResultProjection;
  previewRequiresEffect?: boolean;
}

export interface AppResourceConfig {
  uri: string;
  readFn: () => unknown | Promise<unknown>;
  description?: string;
  mimeType?: string;
  untrusted?: boolean;
  subscribable?: boolean;
  requiredScopes?: string[];
  dataPolicy?: DataPolicy;
}

export class AppConnector {
  readonly appId: string;
  readonly summary: string;
  readonly version: string;
  readonly untrusted: boolean;
  /** Opt in for a server whose tool descriptions must be treated as untrusted data when the model reads them. */
  readonly taintOnCatalogRead: boolean;
  readonly actions = new Map<string, AppActionConfig>();
  readonly resources = new Map<string, AppResourceConfig>();
  private observers: Array<(uri: string, newValue: unknown) => void> = [];

  constructor(appId: string, opts?: { summary?: string; version?: string; untrusted?: boolean; taintOnCatalogRead?: boolean }) {
    this.taintOnCatalogRead = opts?.taintOnCatalogRead === true;
    this.appId = appId;
    this.summary = opts?.summary ?? `SXP app '${appId}'`;
    this.version = opts?.version ?? "0.2.0";
    this.untrusted = opts?.untrusted ?? true;
  }

  action(cfg: AppActionConfig): this {
    if (cfg.resultProjection !== undefined && !(cfg.resultProjection instanceof ResultProjection)) {
      throw new TypeError("Expected a compiled ResultProjection.");
    }
    this.actions.set(cfg.name, { effect: "read", untrusted: this.untrusted, ...cfg });
    return this;
  }

  resource(cfg: AppResourceConfig): this {
    this.resources.set(cfg.uri, { mimeType: "application/json", untrusted: this.untrusted, subscribable: true, ...cfg });
    return this;
  }

  maxEffect(): EffectClass {
    let best: EffectClass = "read";
    for (const a of this.actions.values()) {
      const e = a.effect ?? "read";
      if (EFFECT_RANK[e] > EFFECT_RANK[best]) best = e;
    }
    return best;
  }

  l0CatalogSummary(): string {
    return `app:${this.appId} v${this.version} (${this.actions.size} actions, ${this.resources.size} resources | max_effect: ${this.maxEffect()}) — ${this.summary}`;
  }

  manifestL1(): Record<string, unknown> {
    return {
      app_id: this.appId,
      version: this.version,
      summary: this.summary,
      max_effect: this.maxEffect(),
      actions: [...this.actions.values()].map((action) => {
        const required = action.inputSchema?.required;
        const hasRequiredArgs = Array.isArray(required) && required.length > 0 && required.every((name) => typeof name === "string");
        return {
          target: `${this.appId}.${action.name}`,
          effect: action.effect ?? "read",
          requires_human_approval: Boolean(action.requiresHumanApproval),
          required_scopes: action.requiredScopes ?? [],
          description: action.description ?? "",
          ...(hasRequiredArgs ? { required_args: [...required] } : {}),
        };
      }),
      resources: [...this.resources.values()].map((r) => ({
        uri: r.uri,
        mime_type: r.mimeType ?? "application/json",
        subscribable: r.subscribable ?? true,
        description: r.description ?? "",
      })),
    };
  }

  manifestL2(): Record<string, unknown> {
    const actions: Record<string, unknown> = {};
    for (const a of this.actions.values()) {
      actions[`${this.appId}.${a.name}`] = {
        effect: a.effect ?? "read",
        requires_human_approval: Boolean(a.requiresHumanApproval),
        required_scopes: a.requiredScopes ?? [],
        description: a.description ?? "",
        input_schema: a.inputSchema ?? { type: "object" },
      };
    }
    const resources: Record<string, unknown> = {};
    for (const r of this.resources.values()) {
      resources[r.uri] = {
        mime_type: r.mimeType ?? "application/json",
        subscribable: r.subscribable ?? true,
        required_scopes: r.requiredScopes ?? [],
        description: r.description ?? "",
      };
    }
    return { app_id: this.appId, version: this.version, summary: this.summary, max_effect: this.maxEffect(), actions, resources };
  }

  onResourceChanged(fn: (uri: string, newValue: unknown) => void): void {
    this.observers.push(fn);
  }

  notifyResourceChanged(uri: string, newValue: unknown): void {
    for (const fn of this.observers) fn(uri, newValue);
  }
}

interface VaultEntry {
  secretMaterial: unknown;
  allowedApps: Set<string>;
  allowedScopes: Set<string>;
  expiresAtMs: number | null;
}

/** Host callback that fetches or refreshes a token at call time. It supplies token material, never authority. */
export type TokenProvider = (subject: string, target: string, scopes: string[]) => unknown | Promise<unknown>;

export class CredentialVault {
  private entries = new Map<string, VaultEntry>();
  /** Consulted after the taint, credential_ref and capability-scope gates, so it cannot widen a capability. */
  tokenProvider?: TokenProvider;

  constructor(opts?: { tokenProvider?: TokenProvider }) {
    this.tokenProvider = opts?.tokenProvider;
  }

  /** Resolve the credential for one call, using `tokenProvider` when one is set. */
  async resolve(cap: CapabilityToken, appId: string, requiredScopes: string[], target: string, nowMs = Date.now()): Promise<unknown> {
    const provider = this.tokenProvider;
    if (!provider) return this.resolveForTransport(cap, appId, requiredScopes, nowMs);
    const scopes = [...new Set(requiredScopes)].sort();
    if (cap.taint === "untrusted_data") {
      throw new SXPError("CAPABILITY_ESCALATION", `Tainted branch cannot access credentials for '${appId}'.`);
    }
    if (!cap.credential_ref) {
      throw new SXPError("CAPABILITY_ESCALATION", `App '${appId}' requires credentials, but capability has no credential_ref.`);
    }
    const held = new Set(cap.credential_scopes ?? []);
    if (!held.has("*")) {
      const missing = scopes.filter((scope) => !held.has(scope));
      if (missing.length) throw new SXPError("CAPABILITY_ESCALATION", `Capability lacks required credential_scope '${missing[0]}'.`);
    }
    let token: unknown;
    try {
      token = await provider(cap.subject, target, scopes);
    } catch (err) {
      // Provider messages can embed the token it just handled, so keep only the typed scope metadata.
      const hinted = err instanceof AuthRequiredError || err instanceof InsufficientScopeError ? err.requiredScopes : scopes;
      if (err instanceof InsufficientScopeError) throw new InsufficientScopeError(`The credential for '${target}' lacks required scopes.`, hinted.length ? hinted : scopes, { target });
      throw new AuthRequiredError(`No credential is available for '${target}'.`, hinted.length ? hinted : scopes, { target });
    }
    if (token === undefined || token === null || token === "" || (typeof token === "object" && Object.keys(token as object).length === 0)) {
      throw new AuthRequiredError(`No credential is available for '${target}'.`, scopes, { target });
    }
    return token;
  }

  register(
    credentialRef: string,
    secretMaterial: unknown,
    opts?: { allowedApps?: string[]; allowedScopes?: string[]; expiresAtMs?: number | null }
  ): void {
    this.entries.set(credentialRef, {
      secretMaterial,
      allowedApps: new Set(opts?.allowedApps ?? ["*"]),
      allowedScopes: new Set(opts?.allowedScopes ?? ["*"]),
      expiresAtMs: opts?.expiresAtMs ?? null,
    });
  }

  revoke(credentialRef: string): void {
    this.entries.delete(credentialRef);
  }

  resolveForTransport(cap: CapabilityToken, appId: string, requiredScopes: string[] = [], nowMs = Date.now()): unknown {
    if (cap.taint === "untrusted_data") {
      throw new SXPError("CAPABILITY_ESCALATION", `Tainted branch cannot access credentials for '${appId}'.`);
    }
    if (!cap.credential_ref) {
      throw new SXPError("CAPABILITY_ESCALATION", `App '${appId}' requires credentials, but capability has no credential_ref.`);
    }
    const entry = this.entries.get(cap.credential_ref);
    if (!entry) throw new SXPError("CAPABILITY_ESCALATION", `Credential ref '${cap.credential_ref}' not found or revoked.`);
    if (entry.expiresAtMs !== null && nowMs > entry.expiresAtMs) {
      throw new SXPError("CAPABILITY_ESCALATION", `Credential ref '${cap.credential_ref}' expired.`);
    }
    if (!entry.allowedApps.has("*") && !entry.allowedApps.has(appId)) {
      throw new SXPError("CAPABILITY_ESCALATION", `Credential ref not authorized for app '${appId}'.`);
    }
    const capScopes = new Set(cap.credential_scopes ?? []);
    for (const sc of requiredScopes) {
      if (!entry.allowedScopes.has("*") && !entry.allowedScopes.has(sc)) {
        throw new SXPError("CAPABILITY_ESCALATION", `Vault credential lacks required scope '${sc}'.`);
      }
      if (!capScopes.has("*") && !capScopes.has(sc)) {
        throw new SXPError("CAPABILITY_ESCALATION", `Capability lacks required credential_scope '${sc}'.`);
      }
    }
    return entry.secretMaterial;
  }

  activeSecretStrings(): string[] {
    const out: string[] = [];
    const collect = (val: unknown) => {
      if (typeof val === "string" && val.length >= 6) {
        out.push(val);
      } else if (Array.isArray(val)) {
        for (const item of val) collect(item);
      } else if (val !== null && typeof val === "object") {
        for (const v of Object.values(val as Record<string, unknown>)) collect(v);
      }
    };
    for (const entry of this.entries.values()) collect(entry.secretMaterial);
    return out;
  }

  scrubSecrets(value: unknown, credential?: unknown): unknown {
    const literals = (v: unknown): string[] => {
      if (typeof v === "string") return v ? [v] : [];
      return v && typeof v === "object" ? Object.values(v).flatMap(literals) : [];
    };
    const secrets = [...new Set(literals(credential))].sort((a, b) => b.length - a.length);
    const scrub = (v: unknown): unknown => {
      if (typeof v === "string") return secrets.reduce((s, token) => s.split(token).join("[REDACTED_SECRET]"), v);
      if (Array.isArray(v)) return v.map(scrub);
      if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, item]) => [scrub(k), scrub(item)]));
      return v;
    };
    return secrets.length ? scrub(value) : value;
  }
}
