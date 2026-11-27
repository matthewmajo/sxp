import { canonicalJson, contentHash } from "./canonical.js";
import { checkClearance, DEFAULT_POLICY } from "./privacy.js";
import type { Clearance, DataPolicy, Provenance, RefHandle, TaintLevel } from "./types.js";

const MAX_L0_FIELDS = 5;
const MAX_L0_CHARS = 180;
const MAX_L1_KEYS = 64;

export function extractL0(
  payload: unknown,
  opts?: { senderL0Hint?: string; trustSenderHint?: boolean; schemaKeys?: string[]; piiFields?: string[] }
): { l0Summary: string; l0Keys: string[]; unprojectedFields: string[] } {
  const piiSet = new Set(opts?.piiFields ?? []);
  let l0Keys: string[] = [];
  let unprojectedFields: string[] = [];
  let autoSummary = "";

  if (payload !== null && typeof payload === "object" && !Array.isArray(payload)) {
    const obj = payload as Record<string, unknown>;
    const allKeys = Object.keys(obj);
    const safeKeys = allKeys.filter((k) => !piiSet.has(k));
    const scalars = safeKeys.slice(0, MAX_L1_KEYS).filter((k) => {
      const v = obj[k];
      return (typeof v === "string" || typeof v === "number" || typeof v === "boolean") && String(v).length <= 64;
    });
    const chosen = opts?.schemaKeys
      ? opts.schemaKeys.filter((k) => k in obj && !piiSet.has(k)).slice(0, MAX_L0_FIELDS)
      : (scalars.length > 0 ? scalars : safeKeys).slice(0, MAX_L0_FIELDS);
    l0Keys = chosen;
    unprojectedFields = allKeys.filter((k) => !chosen.includes(k));
    const parts = chosen.map((k) => {
      const v = obj[k];
      if (v !== null && typeof v === "object") return `${k}=<${Array.isArray(v) ? "list" : "dict"}:${Array.isArray(v) ? v.length : Object.keys(v).length}>`;
      const s = String(v).replace(/[\x00-\x1f\x7f]+/g, " ").trim();
      return `${k}=${s.length <= 48 ? s : s.slice(0, 45) + "..."}`;
    });
    autoSummary = parts.length > 0 ? `object(${allKeys.length} keys): ${parts.join(", ")}` : `object(${allKeys.length} keys)`;
  } else if (Array.isArray(payload)) {
    autoSummary = `list(${payload.length} items)`;
  } else if (typeof payload === "string") {
    const clipped = payload.slice(0, MAX_L0_CHARS + 32).replace(/[\x00-\x1f\x7f]+/g, " ").trim();
    autoSummary = `text(${payload.length} chars): ${clipped.length > MAX_L0_CHARS ? clipped.slice(0, MAX_L0_CHARS - 3) + "..." : clipped}`;
  } else {
    autoSummary = `${typeof payload}: ${String(payload)}`;
  }
  return { l0Summary: opts?.trustSenderHint && opts.senderL0Hint ? opts.senderL0Hint : autoSummary, l0Keys, unprojectedFields };
}

export function buildL1View(payload: unknown, piiFields: string[] = []): Record<string, unknown> {
  const piiSet = new Set(piiFields);
  if (payload !== null && typeof payload === "object" && !Array.isArray(payload)) {
    const obj = payload as Record<string, unknown>;
    const allKeys = Object.keys(obj);
    const fields: Record<string, unknown> = {};
    for (const k of allKeys.slice(0, MAX_L1_KEYS)) fields[k] = piiSet.has(k) ? "[PII_REDACTED]" : obj[k];
    return { kind: "object", key_count: allKeys.length, keys: allKeys, fields };
  }
  if (Array.isArray(payload)) return { kind: "list", count: payload.length, preview_items: payload.slice(0, 3) };
  if (typeof payload === "string") return { kind: "text", char_count: payload.length, head: payload.slice(0, 512) };
  return { kind: typeof payload, value: payload };
}

export class HandleStore {
  private blobs = new Map<string, { value: unknown; bytes: number }>();
  private ephemeralBlobs = new Map<string, unknown>();
  private handles = new Map<string, RefHandle>();
  private shortToFull = new Map<string, string>();
  private l1Cache = new Map<string, Record<string, unknown>>();
  private counter = 0;
  private totalBytes = 0;
  private readonly maxBytes: number | null;
  private readonly maxItems: number | null;

  constructor(opts?: { maxBytes?: number; maxItems?: number }) {
    this.maxBytes = opts?.maxBytes ?? null;
    this.maxItems = opts?.maxItems ?? null;
  }

  private evictIfNeeded(): void {
    for (const [refId, entry] of this.blobs) {
      if ((this.maxItems === null || this.blobs.size <= this.maxItems) && (this.maxBytes === null || this.totalBytes <= this.maxBytes)) break;
      this.blobs.delete(refId);
      this.totalBytes -= entry.bytes;
      const h = this.handles.get(refId);
      if (h) this.shortToFull.delete(h.short_id);
      this.handles.delete(refId);
      this.l1Cache.delete(refId);
    }
  }

  async put(
    payload: unknown,
    opts?: { label?: string; taint?: TaintLevel; policy?: DataPolicy; provenance?: Provenance | null; senderL0Hint?: string; expiresAtMs?: number | null; schemaKeys?: string[]; l1Override?: Record<string, unknown> }
  ): Promise<RefHandle> {
    const taint = opts?.taint ?? "trusted_data";
    const policy: DataPolicy = { ...DEFAULT_POLICY, ...(opts?.policy ?? {}) };
    const canonical = canonicalJson(payload);
    const byteSize = new TextEncoder().encode(canonical).byteLength;
    const refId = await contentHash(payload);

    if (policy.ephemeral) {
      this.ephemeralBlobs.set(refId, payload);
    } else if (this.blobs.has(refId)) {
      const existingBlob = this.blobs.get(refId)!;
      this.blobs.delete(refId);
      this.blobs.set(refId, existingBlob);
    } else {
      this.blobs.set(refId, { value: payload, bytes: byteSize });
      this.totalBytes += byteSize;
      this.evictIfNeeded();
    }

    const trustHint = taint !== "untrusted_data";
    const { l0Summary, l0Keys, unprojectedFields } = extractL0(payload, {
      senderL0Hint: opts?.senderL0Hint, trustSenderHint: trustHint, schemaKeys: opts?.schemaKeys, piiFields: policy.pii_fields,
    });
    const anomalies: string[] = [];
    if (unprojectedFields.length > 0 && !(opts?.l1Override && trustHint)) anomalies.push(`${unprojectedFields.length} unprojected field(s) in L1 (${unprojectedFields.slice(0, 4).join(", ")})`);
    if (opts?.senderL0Hint && !trustHint) anomalies.push("Sender L0 summary ignored (untrusted peer); receiver extracted L0 deterministically.");

    let shortId = this.handles.get(refId)?.short_id;
    if (!shortId) {
      this.counter += 1;
      shortId = `REF#${this.counter}`;
      this.shortToFull.set(shortId, refId);
    }

    const handle: RefHandle = {
      ref_id: refId, short_id: shortId, label: opts?.label ?? "artifact", taint, policy, byte_size: byteSize,
      l0_summary: l0Summary, l0_keys: l0Keys, unprojected_fields: unprojectedFields, anomalies,
      provenance: opts?.provenance ?? null, created_at_ms: Date.now(), expires_at_ms: opts?.expiresAtMs ?? null,
    };
    this.handles.set(refId, handle);
    if (opts?.l1Override && trustHint) this.l1Cache.set(refId, opts.l1Override);
    else this.l1Cache.delete(refId);
    return handle;
  }

  inspect(refOrShort: string, view: "l0" | "fields" | "raw" = "fields", opts?: { clearance?: Clearance; keys?: string[]; offset?: number; limit?: number }): Record<string, unknown> {
    const refId = this.shortToFull.get(refOrShort) ?? refOrShort;
    const handle = this.handles.get(refId);
    if (handle && opts?.clearance) checkClearance(opts.clearance, handle.policy, `inspect(${refOrShort})`);
    let rawVal: unknown;
    if (this.ephemeralBlobs.has(refId)) {
      rawVal = this.ephemeralBlobs.get(refId);
    } else {
      const blobEntry = this.blobs.get(refId);
      if (blobEntry) {
        this.blobs.delete(refId);
        this.blobs.set(refId, blobEntry);
        rawVal = blobEntry.value;
      }
    }

    if (view === "fields") {
      if (opts?.keys && rawVal !== null && typeof rawVal === "object" && !Array.isArray(rawVal)) {
        const obj = rawVal as Record<string, unknown>;
        const piiSet = new Set(handle?.policy.pii_fields ?? []);
        const sliced: Record<string, unknown> = {};
        for (const k of opts.keys) if (k in obj) sliced[k] = piiSet.has(k) ? "[PII_REDACTED]" : obj[k];
        return { ref: handle?.short_id ?? refId, view: "l1", data: { kind: "object_slice", fields: sliced } };
      }
      let l1 = this.l1Cache.get(refId);
      if (!l1) {
        l1 = buildL1View(rawVal, handle?.policy.pii_fields ?? []);
        if (handle) this.l1Cache.set(refId, l1);
      }
      return { ref: handle?.short_id ?? refId, view: "l1", data: l1 };
    }
    if (view === "raw") {
      const offset = opts?.offset ?? 0;
      const limit = opts?.limit;
      if ((limit !== undefined || offset > 0) && (Array.isArray(rawVal) || typeof rawVal === "string")) {
        return { ref: handle?.short_id ?? refId, view: "l2_chunk", offset, data: rawVal.slice(offset, limit === undefined ? undefined : offset + limit) };
      }
      return { ref: handle?.short_id ?? refId, view: "l2", data: rawVal };
    }
    return { view: "l0", ...(handle ?? { ref_id: refId }) };
  }

  purge(refOrShort: string): boolean {
    const refId = this.shortToFull.get(refOrShort) ?? refOrShort;
    const h = this.handles.get(refId);
    if (h) this.shortToFull.delete(h.short_id);
    this.handles.delete(refId);
    this.l1Cache.delete(refId);
    const d1 = this.ephemeralBlobs.delete(refId);
    const entry = this.blobs.get(refId);
    if (entry) {
      this.totalBytes -= entry.bytes;
      this.blobs.delete(refId);
      return true;
    }
    return Boolean(h || d1);
  }

  sweepExpired(nowMs = Date.now()): string[] {
    const purged: string[] = [];
    for (const [refId, h] of this.handles) {
      if ((h.expires_at_ms !== null && nowMs > h.expires_at_ms) || (h.policy.ttl_ms != null && nowMs > h.created_at_ms + h.policy.ttl_ms)) {
        this.purge(refId);
        purged.push(refId);
      }
    }
    return purged;
  }

  allHandles(includeEphemeral = true): RefHandle[] {
    return [...this.handles.values()].filter((h) => includeEphemeral || !h.policy.ephemeral);
  }
}
