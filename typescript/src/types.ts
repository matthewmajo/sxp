export const SXP_VERSION = "2.0.0";

export type TaintLevel = "instruction" | "trusted_data" | "untrusted_data";
export type DataClassification = "public" | "internal" | "confidential" | "restricted";
export type EffectClass = "read" | "idempotent" | "soft_hold" | "best_effort_undo" | "unverified_write" | "irreversible";
export type ProjectionMode = "standard" | "compact" | "flat" | "unified";

export const EFFECT_RANK: Record<EffectClass, number> = {
  read: 0, idempotent: 1, soft_hold: 2, best_effort_undo: 3, unverified_write: 4, irreversible: 5,
};
export const TAINT_RANK: Record<TaintLevel, number> = {
  instruction: 0, trusted_data: 1, untrusted_data: 2,
};
export const CLASSIFICATION_RANK: Record<DataClassification, number> = {
  public: 0, internal: 1, confidential: 2, restricted: 3,
};

export interface DataPolicy {
  classification: DataClassification;
  residency?: string | null;
  residencies?: string[];
  allowed_purposes?: string[];
  ephemeral?: boolean;
  ttl_ms?: number | null;
  pii_fields?: string[];
}

export interface Clearance {
  max_classification: DataClassification;
  allowed_residencies: string[];
  allowed_purposes: string[];
}

export interface CapabilityToken {
  token_id: string;
  issuer: string;
  subject: string;
  taint: TaintLevel;
  allowed_actions: string[];
  allowed_scopes: string[];
  max_effect: EffectClass;
  expires_at_ms: number | null;
  credential_ref?: string | null;
  credential_scopes?: string[];
  clearance?: Clearance;
  signature: string | null;
}

export interface BudgetLimit {
  wall_ms?: number | null;
  tokens?: number | null;
  cost_micros?: number | null;
  depth?: number | null;
  reserve_ratio?: number;
}

export interface HardRail {
  id: string;
  kind: "max_numeric_arg" | "require_preview" | "require_human_approval" | "block_tainted_egress" | "deny_domains" | "custom";
  description: string;
  params: Record<string, unknown>;
  signature?: string | null;
  validator?: (action: string, args: Record<string, unknown>, effect: EffectClass) => string | null;
}

export const HardRail = {
  custom(id: string, description: string, validator: NonNullable<HardRail["validator"]>): HardRail {
    return { id, description, kind: "custom", params: {}, validator };
  },
  blockTaintedEgress(opts?: { allowHumanApproved?: boolean }): HardRail {
    return { id: "block_tainted_egress", description: "Block actions after untrusted reads", kind: "block_tainted_egress",
      params: { allow_human_approved: opts?.allowHumanApproved === true } };
  },
};

export interface ProvenanceRoot {
  hash: string;
  origin: string;
  substrate: string;
  weight: number;
  verified: boolean;
  signature?: string | null;
}

export interface Provenance {
  roots: ProvenanceRoot[];
  substrate: string;
}

export interface ProfileDescriptor {
  active: string;
  supported: string[];
}

export interface CoreEnvelope {
  id: string;
  causal_parent: string | null;
  capability: CapabilityToken;
  budget: BudgetLimit;
  effect: EffectClass;
  rails: HardRail[];
  provenance: Provenance | null;
  profile: ProfileDescriptor;
  payload: Record<string, unknown>;
}

export interface RefHandle {
  ref_id: string;
  short_id: string;
  label: string;
  taint: TaintLevel;
  policy: DataPolicy;
  byte_size: number;
  l0_summary: string;
  l0_keys: string[];
  unprojected_fields: string[];
  anomalies: string[];
  provenance: Provenance | null;
  created_at_ms: number;
  expires_at_ms: number | null;
}

export interface ElicitationRequest {
  elicit_id: string;
  source_id: string;
  kind: "disambiguate" | "consent" | "2fa" | "input";
  prompt: string;
  input_schema: Record<string, unknown>;
  expires_at_ms: number;
  status: "pending" | "resolved" | "declined" | "expired";
  response?: Record<string, unknown>;
}

export class SXPError extends Error {
  readonly code: string;
  readonly recoveryHint?: string;
  constructor(code: string, message: string, recoveryHint?: string) {
    super(message);
    this.code = code;
    this.recoveryHint = recoveryHint;
  }
  toDiagnostic(): string {
    return this.recoveryHint ? `Blocked (${this.code}): ${this.message} ${this.recoveryHint}` : `Blocked (${this.code}): ${this.message}`;
  }
}

/**
 * Throw from a tool only when it can PROVE nothing was committed (it refused before any remote effect).
 *
 * It is the one failure that lets the kernel refund the call's spend reservation. Anything else a tool throws (a
 * timeout, a broken connection, an unexpected error) does not prove the effect did not happen, so the reservation
 * stays counted against the cap as `uncertain` until the host reconciles it.
 */
export class NotCommittedError extends SXPError {
  constructor(message = "The call was rejected before anything was committed.", recoveryHint?: string) {
    super("NOT_COMMITTED", message, recoveryHint);
  }
}

/**
 * A call with spend at stake failed in a way that does not prove the effect did not happen. The reservation stays
 * counted against the cap. `receipt` identifies it: once the host has checked the external system,
 * `kernel.reconcileSpend(receipt, { committed })` confirms the charge or releases it.
 */
export class OutcomeUncertainError extends SXPError {
  readonly receipt?: string;
  constructor(message: string, recoveryHint?: string, opts?: { receipt?: string; cause?: unknown }) {
    super("OUTCOME_UNCERTAIN", message, recoveryHint);
    this.receipt = opts?.receipt;
    if (opts?.cause !== undefined) this.cause = opts.cause;
  }
}

const MAX_SCOPES = 32;

/** Scope names come from hosts and upstream servers, so bound them and keep them on one line. */
function cleanScopes(scopes: Iterable<unknown>): string[] {
  const out = new Set<string>();
  for (const scope of Array.from(scopes).slice(0, MAX_SCOPES)) {
    const clean = String(scope).replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]+/g, " ").trim().slice(0, 256);
    if (clean) out.add(clean);
  }
  return [...out].sort();
}

/** A credential problem a host can fix by obtaining consent, with the scopes it must ask for. */
export class ScopeError extends SXPError {
  readonly requiredScopes: string[];
  readonly target?: string;
  protected constructor(code: "AUTH_REQUIRED" | "INSUFFICIENT_SCOPE", message: string, requiredScopes: Iterable<unknown> = [], opts?: { target?: string; recoveryHint?: string }) {
    super(code, message, opts?.recoveryHint ?? "Ask the user to consent to the listed scopes, then retry the call.");
    this.requiredScopes = cleanScopes(requiredScopes);
    this.target = opts?.target === undefined ? undefined : String(opts.target).replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]+/g, " ").slice(0, 256);
  }
  toDict(): { code: string; required_scopes: string[]; target: string | null } {
    return { code: this.code, required_scopes: [...this.requiredScopes], target: this.target ?? null };
  }
  /** Rebuild with the same concrete class, so `instanceof` and the code survive call-scoped scrubbing. */
  scrubbed(scrub: (value: string) => string): ScopeError {
    const Rebuilt = this.constructor as new (message: string, scopes: Iterable<unknown>, opts?: { target?: string; recoveryHint?: string }) => ScopeError;
    return new Rebuilt(scrub(this.message), this.requiredScopes.map(scrub),
      { target: this.target === undefined ? undefined : scrub(this.target), recoveryHint: this.recoveryHint === undefined ? undefined : scrub(this.recoveryHint) });
  }
}

/** No usable credential for the target. The host should run its own consent flow, then retry. */
export class AuthRequiredError extends ScopeError {
  constructor(message: string, requiredScopes: Iterable<unknown> = [], opts?: { target?: string; recoveryHint?: string }) {
    super("AUTH_REQUIRED", message, requiredScopes, opts);
  }
}

/** A credential exists but lacks scopes. The host should request incremental consent, then retry. */
export class InsufficientScopeError extends ScopeError {
  constructor(message: string, requiredScopes: Iterable<unknown> = [], opts?: { target?: string; recoveryHint?: string }) {
    super("INSUFFICIENT_SCOPE", message, requiredScopes, opts);
  }
}
