import { contentHash } from "./canonical.js";
import {
  CLASSIFICATION_RANK,
  SXPError,
  type Clearance,
  type DataClassification,
  type DataPolicy,
} from "./types.js";

export const DEFAULT_CLEARANCE: Clearance = {
  max_classification: "restricted",
  allowed_residencies: ["*"],
  allowed_purposes: ["*"],
};

export const DEFAULT_POLICY: DataPolicy = {
  classification: "internal",
  residency: null,
  allowed_purposes: [],
  ephemeral: false,
  ttl_ms: null,
  pii_fields: [],
};

export function maskPii(value: unknown, fields: Set<string>): unknown {
  if (Array.isArray(value)) return value.map((item) => maskPii(item, fields));
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [
      key, fields.has(key) ? "[PII_REDACTED]" : maskPii(item, fields),
    ]));
  }
  return value;
}

export function intersectGrants(left: string[], right: string[]): string[] {
  if (left.includes("*")) return [...new Set(right)].sort();
  if (right.includes("*")) return [...new Set(left)].sort();
  return [...new Set(left.filter((value) => right.includes(value)))].sort();
}

export function intersectClearance(left: Clearance, right: Clearance): Clearance {
  return {
    max_classification: CLASSIFICATION_RANK[left.max_classification] <= CLASSIFICATION_RANK[right.max_classification]
      ? left.max_classification : right.max_classification,
    allowed_residencies: intersectGrants(left.allowed_residencies, right.allowed_residencies),
    allowed_purposes: intersectGrants(left.allowed_purposes, right.allowed_purposes),
  };
}

export interface FieldRule {
  kind: "bool" | "int" | "float" | "enum" | "regex";
  allowed?: unknown[];
  pattern?: string;
  minValue?: number;
  maxValue?: number;
  maxLength?: number;
}

export interface VerifiedSpan {
  field: string;
  start: number;
  end: number;
  verbatim: string;
  value: unknown;
}

export function policyRegions(policy: DataPolicy): string[] {
  const legacy = policy.residency?.startsWith("conflict:")
    ? policy.residency.slice(9).split("+") : (policy.residency ? [policy.residency] : []);
  return [...new Set([...legacy, ...(policy.residencies ?? [])])].sort();
}

export function mergePolicyWatermark(a: DataPolicy, b: DataPolicy): DataPolicy {
  const classification: DataClassification =
    CLASSIFICATION_RANK[a.classification] >= CLASSIFICATION_RANK[b.classification] ? a.classification : b.classification;
  const residencies = [...new Set([...policyRegions(a), ...policyRegions(b)])].sort();
  const residency = residencies.length > 1 ? "conflict:" + residencies.join("+") : residencies[0] ?? null;
  const aPurp = a.allowed_purposes ?? [];
  const bPurp = b.allowed_purposes ?? [];
  const allowed_purposes =
    aPurp.length === 0 ? [...bPurp] : bPurp.length === 0 ? [...aPurp] : (() => {
      const common = aPurp.filter((p) => bPurp.includes(p)).sort();
      return common.length > 0 ? common : ["__purpose_conflict__"];
    })();
  const pii_fields = [...new Set([...(a.pii_fields ?? []), ...(b.pii_fields ?? [])])].sort();
  const ttl_ms = a.ttl_ms == null ? (b.ttl_ms ?? null) : b.ttl_ms == null ? a.ttl_ms : Math.min(a.ttl_ms, b.ttl_ms);
  return { classification, residency, ...(residencies.length > 1 ? { residencies } : {}), allowed_purposes, ephemeral: Boolean(a.ephemeral || b.ephemeral), ttl_ms, pii_fields };
}

export function checkClearance(clearance: Clearance, policy: DataPolicy, contextLabel = "sink", declaredPurpose?: string): void {
  if (CLASSIFICATION_RANK[policy.classification] > CLASSIFICATION_RANK[clearance.max_classification]) {
    throw new SXPError("PRIVACY_VIOLATION", `Data classified '${policy.classification}' exceeds ${contextLabel} clearance '${clearance.max_classification}'.`);
  }
  const reqRes = policyRegions(policy);
  if (reqRes.length > 0 && !clearance.allowed_residencies.includes("*")) {
    const missing = reqRes.filter((r) => !clearance.allowed_residencies.includes(r));
    if (missing.length > 0) {
      throw new SXPError("PRIVACY_VIOLATION", `Data requires residencies [${reqRes.join(", ")}] (unpermitted: [${missing.join(", ")}]) at ${contextLabel}.`);
    }
  }
  const purposes = policy.allowed_purposes ?? [];
  if (purposes.length > 0) {
    if (purposes.includes("__purpose_conflict__")) throw new SXPError("PRIVACY_VIOLATION", "Disjoint data purposes cannot egress.");
    if (declaredPurpose !== undefined && !purposes.includes(declaredPurpose)) {
      throw new SXPError("PRIVACY_VIOLATION", `Unauthorized purpose '${declaredPurpose}'.`);
    } else if (declaredPurpose === undefined && !clearance.allowed_purposes.includes("*") && !clearance.allowed_purposes.some((p) => purposes.includes(p))) {
      throw new SXPError("PRIVACY_VIOLATION", `Data purposes do not overlap ${contextLabel} allowed_purposes.`);
    }
  }
}

export function canAccessPolicy(clearance: Clearance, policy: DataPolicy, declaredPurpose?: string): boolean {
  try {
    checkClearance(clearance, policy, "check", declaredPurpose);
    return true;
  } catch {
    return false;
  }
}

export function attenuateClearance(parent: Clearance, child: Partial<Clearance>): Clearance {
  const max_classification = child.max_classification ?? parent.max_classification;
  if (CLASSIFICATION_RANK[max_classification] > CLASSIFICATION_RANK[parent.max_classification]) {
    throw new SXPError("PRIVACY_VIOLATION", "Cannot escalate clearance classification.");
  }
  const allowed_residencies = child.allowed_residencies ?? parent.allowed_residencies;
  if (!parent.allowed_residencies.includes("*")) {
    const ps = new Set(parent.allowed_residencies);
    if (allowed_residencies.includes("*") || allowed_residencies.some((r) => !ps.has(r))) {
      throw new SXPError("PRIVACY_VIOLATION", "Cannot widen allowed_residencies.");
    }
  }
  const allowed_purposes = child.allowed_purposes ?? parent.allowed_purposes;
  if (!parent.allowed_purposes.includes("*")) {
    const ps = new Set(parent.allowed_purposes);
    if (allowed_purposes.includes("*") || allowed_purposes.some((p) => !ps.has(p))) {
      throw new SXPError("PRIVACY_VIOLATION", "Cannot widen allowed_purposes.");
    }
  }
  return { max_classification, allowed_residencies: [...allowed_residencies], allowed_purposes: [...allowed_purposes] };
}

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;

export function scrubPiiText(text: string): string {
  return text.replace(EMAIL_RE, "[REDACTED_EMAIL]").replace(SSN_RE, "[REDACTED_SSN]");
}

function scrubValue(val: unknown, drop: Set<string>, mask: Set<string>): unknown {
  if (typeof val === "string") return scrubPiiText(val);
  if (Array.isArray(val)) return val.map((v) => scrubValue(v, drop, mask));
  if (val !== null && typeof val === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (!drop.has(k)) out[k] = mask.has(k) ? "[REDACTED]" : scrubValue(v, drop, mask);
    }
    return out;
  }
  return val;
}

function validateRule(name: string, rule: FieldRule, val: unknown): unknown {
  if (rule.kind === "bool") {
    if (typeof val !== "boolean") throw new SXPError("REDUCER_SCHEMA", `Field '${name}' must be boolean.`);
    return val;
  }
  if (rule.kind === "int") {
    if (typeof val !== "number" || !Number.isInteger(val)) throw new SXPError("REDUCER_SCHEMA", `Field '${name}' must be int.`);
    if ((rule.minValue !== undefined && val < rule.minValue) || (rule.maxValue !== undefined && val > rule.maxValue)) throw new SXPError("REDUCER_SCHEMA", `Int out of bounds for '${name}'.`);
    return val;
  }
  if (rule.kind === "float") {
    if (typeof val !== "number" || !Number.isFinite(val)) throw new SXPError("REDUCER_SCHEMA", `Field '${name}' must be float.`);
    if ((rule.minValue !== undefined && val < rule.minValue) || (rule.maxValue !== undefined && val > rule.maxValue)) throw new SXPError("REDUCER_SCHEMA", `Float out of bounds for '${name}'.`);
    return val;
  }
  if (rule.kind === "enum") {
    if (!rule.allowed || !rule.allowed.includes(val)) throw new SXPError("REDUCER_SCHEMA", `Field '${name}' not in allowed enum.`);
    return val;
  }
  if (typeof val !== "string" || val.length > (rule.maxLength ?? 64) || !rule.pattern || !new RegExp(`^(?:${rule.pattern})$`).test(val)) {
    throw new SXPError("REDUCER_SCHEMA", `Field '${name}' failed regex rule.`);
  }
  return val;
}

/** Unified deterministic boundary sanitizer (extract, span-grounded extractSpans, redact, attest). */
export class Reducer {
  private readonly schema: Record<string, FieldRule>;
  private readonly dropFields: Set<string>;
  private readonly maskFields: Set<string>;
  private readonly targetClassification: DataClassification;
  private readonly targetResidency: string | null;

  constructor(opts?: {
    schema?: Record<string, FieldRule>;
    dropFields?: string[];
    maskFields?: string[];
    targetClassification?: DataClassification;
    targetResidency?: string | null;
  }) {
    this.schema = opts?.schema ?? {};
    this.dropFields = new Set(opts?.dropFields ?? []);
    this.maskFields = new Set(opts?.maskFields ?? []);
    this.targetClassification = opts?.targetClassification ?? "public";
    this.targetResidency = opts?.targetResidency ?? null;
  }

  extract(raw: unknown, extractor: (v: unknown) => Record<string, unknown>): Record<string, unknown> {
    const extracted = extractor(raw);
    const allowed = new Set(Object.keys(this.schema));
    for (const k of Object.keys(extracted)) {
      if (!allowed.has(k)) throw new SXPError("REDUCER_SCHEMA", `Unexpected field '${k}'.`);
    }
    const out: Record<string, unknown> = {};
    for (const [k, rule] of Object.entries(this.schema)) {
      if (!Object.hasOwn(extracted, k)) throw new SXPError("REDUCER_SCHEMA", `Missing required field '${k}'.`);
      out[k] = validateRule(k, rule, extracted[k]);
    }
    return out;
  }

  extractSpans(
    sourceText: string,
    spanExtractor: (text: string) => Record<string, [number, number] | [number, number, unknown]>
  ): { data: Record<string, unknown>; spans: VerifiedSpan[] } {
    const extracted = spanExtractor(sourceText);
    const allowed = new Set(Object.keys(this.schema));
    for (const k of Object.keys(extracted)) {
      if (!allowed.has(k)) throw new SXPError("REDUCER_SCHEMA", `Unexpected field '${k}'.`);
    }
    const data: Record<string, unknown> = {};
    const spans: VerifiedSpan[] = [];
    const characters = [...sourceText];
    for (const [field, rule] of Object.entries(this.schema)) {
      const entry = extracted[field];
      if (!entry) throw new SXPError("REDUCER_SCHEMA", `Missing span for '${field}'.`);
      const [start, end] = entry;
      if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end <= start || end > characters.length) {
        throw new SXPError("SPAN_OUT_OF_BOUNDS", `Span (${start}, ${end}) out of bounds.`);
      }
      const verbatim = characters.slice(start, end).join("");
      const trimmed = verbatim.trim();
      let parsed: unknown;
      if (rule.kind === "int") {
        const number = trimmed.replace(/[,$\s£€]/g, "");
        parsed = /^[+-]?\d+$/.test(number) ? Number(number) : NaN;
        if (entry.length === 3 && entry[2] !== parsed) throw new SXPError("SPAN_GROUNDING_MISMATCH", `Int mismatch for '${field}'.`);
      } else if (rule.kind === "float") {
        const number = trimmed.replace(/[,$\s£€]/g, "");
        parsed = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(number) ? Number(number) : NaN;
        if (entry.length === 3 && Math.abs(Number(entry[2]) - Number(parsed)) > 1e-9) throw new SXPError("SPAN_GROUNDING_MISMATCH", `Float mismatch for '${field}'.`);
      } else if (rule.kind === "bool") {
        const low = trimmed.toLowerCase();
        if (!["true", "false", "yes", "no", "1", "0"].includes(low)) throw new SXPError("SPAN_PARSE_ERROR", `Invalid bool '${verbatim}'.`);
        parsed = ["true", "yes", "1"].includes(low);
        if (entry.length === 3 && entry[2] !== parsed) throw new SXPError("SPAN_GROUNDING_MISMATCH", `Bool mismatch for '${field}'.`);
      } else if (rule.kind === "enum") {
        const match = (rule.allowed ?? []).find((x) => String(x).toLowerCase() === trimmed.toLowerCase());
        if (entry.length === 3 && String(entry[2]).toLowerCase() !== trimmed.toLowerCase()) throw new SXPError("SPAN_GROUNDING_MISMATCH", `Enum mismatch for '${field}'.`);
        parsed = match;
      } else {
        if (entry.length === 3 && entry[2] !== verbatim && entry[2] !== trimmed) throw new SXPError("SPAN_GROUNDING_MISMATCH", `Regex mismatch for '${field}'.`);
        parsed = trimmed;
      }
      const val = validateRule(field, rule, parsed);
      data[field] = val;
      spans.push({ field, start, end, verbatim, value: val });
    }
    return { data, spans };
  }

  redact(raw: unknown, sourcePolicy?: DataPolicy): { data: unknown; policy: DataPolicy } {
    const drops = new Set(this.dropFields);
    for (const f of sourcePolicy?.pii_fields ?? []) drops.add(f);
    return {
      data: scrubValue(raw, drops, this.maskFields),
      policy: {
        classification: this.targetClassification,
        residency: this.targetResidency,
        allowed_purposes: sourcePolicy?.allowed_purposes ?? [],
        ephemeral: false,
      },
    };
  }

  static async attest(raw: unknown, predicateName: string, fn: (v: unknown) => boolean): Promise<Record<string, unknown>> {
    return {
      predicate: predicateName,
      satisfied: Boolean(fn(raw)),
      disclosure_tier: "predicate_only",
      commitment_hash: await contentHash(raw),
      issued_at_ms: Date.now(),
    };
  }
}
