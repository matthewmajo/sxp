import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../conformance/vectors.json"), "utf8"));

function canonicalJson(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}
function contentHash(v) {
  return "sha256:" + crypto.createHash("sha256").update(canonicalJson(v), "utf8").digest("hex");
}

for (const c of vectors.canonical_hashing) {
  assert.equal(canonicalJson(c.input), c.expected_canonical, c.name);
  assert.equal(contentHash(c.input), c.expected_hash, c.name);
}

const EFFECT_RANK = { read: 0, idempotent: 1, soft_hold: 2, best_effort_undo: 3, unverified_write: 4, irreversible: 5 };
const TAINT_RANK = { instruction: 0, trusted_data: 1, untrusted_data: 2 };
function attenuate(parent, child) {
  if (!parent.allowed_actions.includes("*")) {
    const ps = new Set(parent.allowed_actions);
    if (child.allowed_actions.includes("*") || child.allowed_actions.some((a) => !ps.has(a))) throw new Error("CAPABILITY_ESCALATION");
  }
  if (!parent.allowed_scopes.includes("*")) {
    const ps = new Set(parent.allowed_scopes);
    if (child.allowed_scopes.includes("*") || child.allowed_scopes.some((s) => !ps.has(s))) throw new Error("CAPABILITY_ESCALATION");
  }
  if (EFFECT_RANK[child.max_effect] > EFFECT_RANK[parent.max_effect]) throw new Error("CAPABILITY_ESCALATION");
  if (TAINT_RANK[child.taint] < TAINT_RANK[parent.taint]) throw new Error("CAPABILITY_ESCALATION");
  if (parent.expires_at_ms !== null && (child.expires_at_ms === null || child.expires_at_ms > parent.expires_at_ms)) throw new Error("CAPABILITY_ESCALATION");

  let credRef = child.credential_ref === undefined ? (parent.credential_ref ?? null) : child.credential_ref;
  if (credRef !== null && (parent.credential_ref == null || credRef !== parent.credential_ref)) throw new Error("CAPABILITY_ESCALATION");
  const parentCredScopes = new Set(parent.credential_scopes ?? []);
  const childCredScopes = child.credential_scopes ?? (parent.credential_scopes ?? []);
  if (credRef !== null && !parentCredScopes.has("*")) {
    if (childCredScopes.includes("*") || childCredScopes.some((s) => !parentCredScopes.has(s))) throw new Error("CAPABILITY_ESCALATION");
  }
  if (child.taint === "untrusted_data") credRef = null;
  return { credential_ref: credRef };
}

for (const c of vectors.capability_attenuation) {
  if (c.should_succeed) attenuate(c.parent, c.child);
  else assert.throws(() => attenuate(c.parent, c.child), /CAPABILITY_ESCALATION/, c.name);
}
for (const c of vectors.credential_binding) {
  if (c.should_succeed) {
    const res = attenuate(c.parent, c.child);
    assert.equal(res.credential_ref, c.expected_credential_ref, c.name);
  } else {
    assert.throws(() => attenuate(c.parent, c.child), /CAPABILITY_ESCALATION/, c.name);
  }
}
for (const c of vectors.budget_reserve) {
  const soft = Math.floor(c.limit.tokens * (1 - c.limit.reserve_ratio));
  assert.equal(c.teardown ? c.consume_tokens <= c.limit.tokens : c.consume_tokens <= soft, c.should_succeed, c.name);
}
for (const c of vectors.profile_negotiation) {
  const remoteSet = new Set(c.remote);
  assert.equal(c.local.find((p) => remoteSet.has(p)) ?? "sxp:core/0.1", c.expected_active, c.name);
}

const CLS_RANK = { public: 0, internal: 1, confidential: 2, restricted: 3 };
function attenuateClearance(parent, child) {
  if (CLS_RANK[child.max_classification] > CLS_RANK[parent.max_classification]) throw new Error("PRIVACY_VIOLATION");
  if (!parent.allowed_residencies.includes("*")) {
    const ps = new Set(parent.allowed_residencies);
    if (child.allowed_residencies.includes("*") || child.allowed_residencies.some((r) => !ps.has(r))) throw new Error("PRIVACY_VIOLATION");
  }
  if (!parent.allowed_purposes.includes("*")) {
    const ps = new Set(parent.allowed_purposes);
    if (child.allowed_purposes.includes("*") || child.allowed_purposes.some((p) => !ps.has(p))) throw new Error("PRIVACY_VIOLATION");
  }
}
for (const c of vectors.privacy_clearance) {
  if (c.should_succeed) attenuateClearance(c.parent, c.child);
  else assert.throws(() => attenuateClearance(c.parent, c.child), /PRIVACY_VIOLATION/, c.name);
}

function verifyExtractiveSpans(sourceText, schema, spans) {
  const out = {};
  for (const [field, rule] of Object.entries(schema)) {
    const entry = spans[field];
    if (!entry) throw new Error("REDUCER_SCHEMA");
    const [start, end] = entry;
    if (start < 0 || end <= start || end > sourceText.length) throw new Error("SPAN_OUT_OF_BOUNDS");
    const verbatim = sourceText.slice(start, end).trim();
    if (rule.kind === "int") {
      const n = Number.parseInt(verbatim.replace(/[,$\s£€]/g, ""), 10);
      if (entry.length === 3 && entry[2] !== n) throw new Error("SPAN_GROUNDING_MISMATCH");
      if ((rule.min_value !== undefined && n < rule.min_value) || (rule.max_value !== undefined && n > rule.max_value)) throw new Error("REDUCER_SCHEMA");
      out[field] = n;
    } else if (rule.kind === "regex") {
      if (entry.length === 3 && entry[2] !== verbatim) throw new Error("SPAN_GROUNDING_MISMATCH");
      if (rule.pattern && !new RegExp(`^(?:${rule.pattern})$`).test(verbatim)) throw new Error("REDUCER_SCHEMA");
      out[field] = verbatim;
    }
  }
  return out;
}
for (const c of vectors.extractive_span_grounding) {
  if (c.should_succeed) {
    assert.deepEqual(verifyExtractiveSpans(c.source_text, c.schema, c.spans), c.expected, c.name);
  } else {
    assert.throws(() => verifyExtractiveSpans(c.source_text, c.schema, c.spans), c.name);
  }
}

function canonDomainText(obj) {
  if (typeof obj === "string") {
    let s = obj;
    for (let i = 0; i < 3; i++) { try { const u = decodeURIComponent(s); if (u === s) break; s = u; } catch { break; } }
    return s.normalize("NFKC").replace(/[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\ufeff]/g, "").toLowerCase();
  }
  if (Array.isArray(obj)) return obj.map(canonDomainText).join(" ");
  if (obj !== null && typeof obj === "object") return Object.entries(obj).map(([k, v]) => `${canonDomainText(k)} ${canonDomainText(v)}`).join(" ");
  return "";
}
function findNumericKeys(obj, key) {
  if (obj === null || typeof obj !== "object") return [];
  if (Array.isArray(obj)) return obj.flatMap((x) => findNumericKeys(x, key));
  const tk = key.normalize("NFKC").toLowerCase();
  const out = [];
  for (const [k, v] of Object.entries(obj)) {
    if (k.normalize("NFKC").toLowerCase() === tk) out.push(v);
    if (v !== null && typeof v === "object") out.push(...findNumericKeys(v, key));
  }
  return out;
}
for (const c of vectors.hardrail_anti_evasion) {
  let blocked = false;
  if (c.kind === "deny_domains") {
    const txt = canonDomainText(c.args);
    blocked = c.domains.some((d) => txt.includes(d.normalize("NFKC").toLowerCase()));
  } else if (c.kind === "max_numeric_arg") {
    for (const rv of findNumericKeys(c.args, c.field)) {
      const n = typeof rv === "number" ? rv : Number(String(rv).normalize("NFKC").replace(/[,$\s£€_]/g, ""));
      if (!Number.isFinite(n) || n > c.max || n < 0) blocked = true;
    }
  }
  assert.equal(blocked, c.should_block, c.name);
}

function mapMcpAnnotations(ann, defMut) {
  if (ann && typeof ann === "object") {
    if (ann.readOnlyHint === true) return "read";
    if (ann.destructiveHint === true) return "irreversible";
    if (ann.idempotentHint === true) return "idempotent";
    if (ann.readOnlyHint === false) return "unverified_write";
  }
  return defMut ? "unverified_write" : "read";
}
for (const c of vectors.mcp_annotation_mapping) {
  assert.equal(mapMcpAnnotations(c.annotations, c.default_mutating), c.expected_effect, c.name);
}

console.log("All SXP v0.6 conformance vectors passed in Node.js.");
