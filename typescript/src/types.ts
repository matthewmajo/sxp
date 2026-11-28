export const SXP_VERSION = "1.2.0";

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
