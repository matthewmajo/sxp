/** Portable, deterministic projection of selected fields from a read result. */
import { Reducer, type FieldRule } from "./privacy.js";
import { SXPError } from "./types.js";

const NAME = /^[A-Za-z][A-Za-z0-9_]{0,63}(?![\s\S])/;
const TOKEN = "[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}(?![\\s\\S])";
const IS_TOKEN = new RegExp("^" + TOKEN);
const REJECTED = "RESULT_PROJECTION_REJECTED";

function object(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function name(value: unknown): value is string {
  return typeof value === "string" && NAME.test(value);
}

function compile(rule: unknown): FieldRule {
  if (!object(rule) || !Object.hasOwn(rule, "kind")) throw new TypeError("Each projection field requires a rule object with a kind.");
  const keys = Object.keys(rule);
  if (rule.kind === "bool" && keys.length === 1) return { kind: "bool" };
  if (rule.kind === "identifier" && keys.length === 1) return { kind: "regex", pattern: TOKEN };
  if (rule.kind === "int" && keys.every((key) => ["kind", "minimum", "maximum"].includes(key))) {
    const lower = Object.hasOwn(rule, "minimum") ? rule.minimum : Number.MIN_SAFE_INTEGER;
    const upper = Object.hasOwn(rule, "maximum") ? rule.maximum : Number.MAX_SAFE_INTEGER;
    if (typeof lower === "number" && typeof upper === "number" &&
        Number.isSafeInteger(lower) && Number.isSafeInteger(upper) && lower <= upper) {
      return { kind: "int", minValue: lower, maxValue: upper };
    }
  }
  if (rule.kind === "enum" && keys.length === 2 && Object.hasOwn(rule, "allowed")) {
    const values = rule.allowed;
    if (Array.isArray(values) && values.length > 0 &&
        [...values].every((value) => typeof value === "string" && IS_TOKEN.test(value))) {
      return { kind: "enum", allowed: [...values] };
    }
  }
  throw new TypeError("Invalid projection field rule.");
}

export class ResultProjection {
  private readonly source?: string;
  private readonly fields: string[];
  private readonly reducer: Reducer;

  readonly declassify: boolean;

  constructor(config: unknown, opts?: { declassify?: boolean }) {
    this.declassify = opts?.declassify === true;
    if (!object(config) || Object.keys(config).some((key) => !["version", "source", "fields"].includes(key))) {
      throw new TypeError("Expected a version 1 projection object.");
    }
    if (!Object.hasOwn(config, "version") || config.version !== 1) {
      throw new TypeError("Unsupported result projection version.");
    }
    if (Object.hasOwn(config, "source")) {
      if (!name(config.source)) throw new TypeError("Projection source must be a field name.");
      this.source = config.source;
    }
    const fields = config.fields;
    if (!Object.hasOwn(config, "fields") || !object(fields) || !Object.keys(fields).length || !Object.keys(fields).every(name)) {
      throw new TypeError("Projection fields must be a nonempty object with valid names.");
    }
    this.fields = Object.keys(fields).sort();
    this.reducer = new Reducer({ schema: Object.fromEntries(this.fields.map((key) => [key, compile(fields[key])])) });
  }

  /** Return only declared, validated fields. Errors contain no result values. */
  project(result: unknown): Record<string, unknown> {
    if (this.source !== undefined) {
      result = object(result) ? Object.getOwnPropertyDescriptor(result, this.source)?.value : undefined;
    }
    if (!object(result) || this.fields.some((key) => !Object.hasOwn(result, key))) {
      throw new SXPError(REJECTED, "Read result is missing the required projection fields.");
    }
    const selected = Object.fromEntries(this.fields.map((key) => {
      const value = Object.getOwnPropertyDescriptor(result, key)?.value;
      return [key, Object.is(value, -0) ? 0 : value];
    }));
    try {
      return this.reducer.extract(selected, (value) => value as Record<string, unknown>);
    } catch (error) {
      if (!(error instanceof SXPError)) throw error;
      throw new SXPError(REJECTED, "Read result did not match the declared field rules.");
    }
  }

  /** Report a policy decision without disclosing data values. */
  explain(result: unknown): { allowed: true; fields: string[] } | { allowed: false; code: string; reason: string } {
    try {
      this.project(result);
    } catch (error) {
      if (!(error instanceof SXPError)) throw error;
      return { allowed: false, code: error.code, reason: error.message };
    }
    return { allowed: true, fields: [...this.fields] };
  }
}
