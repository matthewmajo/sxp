import { canonicalJson, sha256Hex } from "./canonical.js";
import { policyRegions, checkClearance, DEFAULT_POLICY, maskPii } from "./privacy.js";
import { SXPError } from "./types.js";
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
    const fields = Object.fromEntries(allKeys.slice(0, MAX_L1_KEYS).map((k) => [k, piiSet.has(k) ? "[PII_REDACTED]" : obj[k]]));
    return { kind: "object", key_count: allKeys.length, keys: allKeys, fields };
  }
  if (Array.isArray(payload)) return { kind: "list", count: payload.length, preview_items: payload.slice(0, 3) };
  if (typeof payload === "string") return { kind: "text", char_count: payload.length, head: payload.slice(0, 512) };
  return { kind: typeof payload, value: payload };
}

export class HandleStore {
  private protectedRefs = new Set<string>();
  protect(refs: Set<string>) { this.protectedRefs = new Set(refs); }
  private pipeValues = new Map<string, string>();
  private pipeBytes = 0;
  private blobs = new Map<string, { value: unknown; bytes: number }>();
  private handles = new Map<string, RefHandle>();
  private shortToFull = new Map<string, string>();
  private l1Cache = new Map<string, Record<string, unknown>>();
  private byShort = new Map<string, RefHandle>();
  private refShorts = new Map<string, Set<string>>();
  private counter = 0;
  private reservedShorts = new Set<string>();

  emptySibling() {
    return new HandleStore({maxItems:this.maxItems ?? undefined,maxBytes:this.maxBytes ?? undefined,piiIdentityKey:this.piiIdentityKey});
  }
  reserveAlias(alias:string) {
    if (!/^REF#\d+$/.test(alias) || this.byShort.has(alias) || this.reservedShorts.has(alias)) throw Error("Invalid checkpoint alias");
    this.counter=Math.max(this.counter,Number(alias.slice(4)));
    this.reservedShorts.add(alias);
    return alias;
  }
  /** Allocate a `REF#N` alias that stays unreadable until `put({ shortId })` binds it to a real result. */
  reserveShortId(): string {
    const shortId = `REF#${++this.counter}`;
    this.reservedShorts.add(shortId);
    return shortId;
  }

  /** Forget a reservation that will never be bound. The alias becomes an ordinary unknown reference. */
  releaseShortId(shortId: string): void {
    this.reservedShorts.delete(shortId);
  }

  private refusePending(refOrShort: string): void {
    if (this.reservedShorts.has(refOrShort)) throw new SXPError("REF_PENDING", "This reference has no result yet.", "Inspect it for status and retry once it completes.");
  }

  private dropAlias(alias: string): void {
    this.byShort.delete(alias);
    this.shortToFull.delete(alias);
    this.l1Cache.delete(alias);
  }
  private totalBytes = 0;
  private readonly maxBytes: number | null;
  private readonly maxItems: number | null;
  private readonly piiIdentityKey: Uint8Array<ArrayBuffer>;

  constructor(opts?: { maxBytes?: number; maxItems?: number; piiIdentityKey?: Uint8Array }) {
    this.maxBytes = opts?.maxBytes ?? null;
    this.maxItems = opts?.maxItems ?? null;
    if (opts?.piiIdentityKey && opts.piiIdentityKey.byteLength < 32) throw new Error("piiIdentityKey requires at least 32 bytes.");
    this.piiIdentityKey = opts?.piiIdentityKey ? new Uint8Array(opts.piiIdentityKey) : crypto.getRandomValues(new Uint8Array(32));
  }

  private evictIfNeeded(): void {
    for (const [refId, entry] of this.blobs) {
      if ((this.maxItems === null || this.blobs.size <= this.maxItems) && (this.maxBytes === null || this.totalBytes <= this.maxBytes)) break;
      if (!this.protectedRefs.has(refId)) this.purge(refId);
    }
  }

  async put(
    payload: unknown,
    opts?: { retainForPipe?: boolean; label?: string; taint?: TaintLevel; policy?: DataPolicy; provenance?: Provenance | null; senderL0Hint?: string; expiresAtMs?: number | null; schemaKeys?: string[]; l1Override?: Record<string, unknown>; shortId?: string }
  ): Promise<RefHandle> {
    if (opts?.shortId !== undefined && !this.reservedShorts.has(opts.shortId)) {
      throw new Error("shortId must be an alias reserved by reserveShortId().");
    }
    const taint = opts?.taint ?? "trusted_data";
    const policy: DataPolicy = structuredClone({ ...DEFAULT_POLICY, ...(opts?.policy ?? {}) });
    const regions = policyRegions(policy);
    policy.residency = regions.length > 1 ? "conflict:" + regions.join("+") : regions[0] ?? null;
    if (regions.length > 1) policy.residencies = regions;
    else delete policy.residencies;
    const piiFields = new Set(policy.pii_fields ?? []);
    const original = payload;
    const canonical = canonicalJson(piiFields.size ? maskPii(payload, piiFields) : payload);
    payload = JSON.parse(canonical);
    const byteSize = new TextEncoder().encode(canonical).byteLength;
    const createdAtMs = Date.now();
    let expiresAtMs = opts?.expiresAtMs ?? null;
    if (policy.ttl_ms != null) expiresAtMs = Math.min(expiresAtMs ?? Infinity, createdAtMs + policy.ttl_ms);
    const record = { payload, policy, taint, expires_at_ms: expiresAtMs };
    const prefix = piiFields.size ? "SXP-REF/2\n" : "SXP-REF/1\n";
    let recordJson: string;
    if (piiFields.size) {
      const originalBytes = new TextEncoder().encode(prefix + canonicalJson({ ...record, payload: original }));
      const key = await crypto.subtle.importKey("raw", this.piiIdentityKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const tag = new Uint8Array(await crypto.subtle.sign("HMAC", key, originalBytes));
      const piiTag = Array.from(tag, (byte) => byte.toString(16).padStart(2, "0")).join("");
      recordJson = canonicalJson({ ...record, pii_tag: piiTag });
    } else {
      recordJson = canonicalJson(record);
    }
    const refId = `sha256:${await sha256Hex(prefix + recordJson)}`;

    if (this.blobs.has(refId)) {
      const existingBlob = this.blobs.get(refId)!;
      this.blobs.delete(refId);
      this.blobs.set(refId, existingBlob);
    } else {
      this.blobs.set(refId, { value: payload, bytes: byteSize });
      this.totalBytes += byteSize;
      this.evictIfNeeded();
    }

    if (opts?.retainForPipe && piiFields.size && this.blobs.has(refId) && !this.pipeValues.has(refId)) {
      const value = canonicalJson(original);
      this.pipeValues.set(refId, value);
      this.pipeBytes += value.length * 2;
      while (this.pipeBytes > 16 * 1024 * 1024 || this.pipeValues.size > 256) {
        const victim = [...this.pipeValues.keys()].find(key => !this.protectedRefs.has(key));
        if (!victim) break;
        this.dropPipe(victim);
      }
    }
    const trustHint = taint !== "untrusted_data";
    const senderHint = piiFields.size ? undefined : opts?.senderL0Hint;
    const l1Override = piiFields.size ? undefined : opts?.l1Override;
    const { l0Summary, l0Keys, unprojectedFields } = extractL0(payload, {
      senderL0Hint: senderHint, trustSenderHint: trustHint, schemaKeys: opts?.schemaKeys, piiFields: policy.pii_fields,
    });
    const anomalies: string[] = [];
    if (unprojectedFields.length > 0 && !(l1Override && trustHint)) anomalies.push(`${unprojectedFields.length} unprojected field(s) in L1 (${unprojectedFields.slice(0, 4).join(", ")})`);
    if (senderHint && !trustHint) anomalies.push("Sender L0 summary ignored (untrusted peer); receiver extracted L0 deterministically.");

    // `put` awaits above, so re-check: another caller may have bound the reservation in the meantime.
    let shortId: string;
    if (opts?.shortId !== undefined) {
      if (!this.reservedShorts.delete(opts.shortId)) throw new Error("shortId must be an alias reserved by reserveShortId().");
      shortId = opts.shortId;
    } else {
      shortId = `REF#${++this.counter}`;
    }

    const handle: RefHandle = {
      ref_id: refId, short_id: shortId, label: opts?.label ?? "artifact", taint, policy, byte_size: byteSize,
      l0_summary: l0Summary, l0_keys: l0Keys, unprojected_fields: unprojectedFields, anomalies,
      provenance: structuredClone(opts?.provenance ?? null), created_at_ms: createdAtMs, expires_at_ms: expiresAtMs,
    };
    if (!this.blobs.has(refId)) {
      this.shortToFull.delete(shortId);
      return handle;
    }
    const aliases = this.refShorts.get(refId) ?? new Set<string>();
    if (aliases.size >= 256) {
      const oldest = aliases.values().next().value!;
      this.dropAlias(oldest);
      aliases.delete(oldest);
    }
    aliases.add(shortId);
    this.refShorts.set(refId, aliases);
    this.byShort.set(shortId, handle);
    this.shortToFull.set(shortId, refId);
    this.handles.set(refId, handle);
    if (l1Override && trustHint) this.l1Cache.set(shortId, structuredClone(l1Override));
    else this.l1Cache.delete(refId);
    return structuredClone(handle);
  }

  getHandle(refOrShort: string): RefHandle | undefined {
    return structuredClone(this.byShort.get(refOrShort) ?? this.handles.get(refOrShort));
  }

  inspect(refOrShort: string, view: "l0" | "fields" | "raw" = "fields", opts?: { clearance?: Clearance; keys?: string[]; offset?: number; limit?: number }): Record<string, unknown> {
    this.refusePending(refOrShort);
    const refId = this.shortToFull.get(refOrShort) ?? refOrShort;
    const handle = this.byShort.get(refOrShort) ?? this.handles.get(refId);
    if (handle?.expires_at_ms != null && Date.now() > handle.expires_at_ms) throw new Error(`REF has expired: ${refId}`);
    if (handle && opts?.clearance) checkClearance(opts.clearance, handle.policy, `inspect(${refOrShort})`);
    let rawVal: unknown;
    const blobEntry = this.blobs.get(refId);
    if (blobEntry) {
      this.blobs.delete(refId);
      this.blobs.set(refId, blobEntry);
      rawVal = blobEntry.value;
    }

    if (view === "fields") {
      if (opts?.keys && rawVal !== null && typeof rawVal === "object" && !Array.isArray(rawVal)) {
        const obj = rawVal as Record<string, unknown>;
        const piiSet = new Set(handle?.policy.pii_fields ?? []);
        const sliced = Object.fromEntries(opts.keys.filter((k) => Object.hasOwn(obj, k)).map((k) => [k, piiSet.has(k) ? "[PII_REDACTED]" : obj[k]]));
        return { ref: handle?.short_id ?? refId, view: "l1", data: { kind: "object_slice", fields: structuredClone(sliced) } };
      }
      let l1 = this.l1Cache.get(handle?.short_id ?? refId);
      if (!l1) {
        l1 = buildL1View(rawVal, handle?.policy.pii_fields ?? []);
        if (handle) this.l1Cache.set(handle.short_id, l1);
      }
      return { ref: handle?.short_id ?? refId, view: "l1", data: structuredClone(l1) };
    }
    if (view === "raw") {
      const offset = opts?.offset ?? 0;
      const limit = opts?.limit;
      if ((limit !== undefined || offset > 0) && (Array.isArray(rawVal) || typeof rawVal === "string")) {
        return { ref: handle?.short_id ?? refId, view: "l2_chunk", offset, data: structuredClone(rawVal.slice(offset, limit === undefined ? undefined : offset + limit)) };
      }
      return { ref: handle?.short_id ?? refId, view: "l2", data: structuredClone(rawVal) };
    }
    return { view: "l0", ...structuredClone(handle ?? { ref_id: refId }) };
  }

  private dropPipe(ref: string) {
    const stored = this.pipeValues.get(ref);
    if (stored !== undefined) { this.pipeValues.delete(ref); this.pipeBytes -= stored.length * 2; }
  }
  pipeInput(ref: string, clearance: Clearance): unknown {
    const handle = this.getHandle(ref);
    if (!handle) throw new SXPError("UNKNOWN_REF", "Unknown reference");
    const projected = this.inspect(ref, "raw", {clearance});
    if (!handle.policy.pii_fields?.length) return projected.data;
    const raw = this.pipeValues.get(handle.ref_id);
    if (!raw) throw new SXPError("UNKNOWN_REF", "Private payload unavailable");
    return JSON.parse(raw);
  }

  purge(refOrShort: string): boolean {
    const refId = this.shortToFull.get(refOrShort) ?? refOrShort;
    const h = this.handles.get(refId);
    this.dropPipe(refId);
    for (const alias of this.refShorts.get(refId) ?? []) this.dropAlias(alias);
    this.refShorts.delete(refId);
    this.handles.delete(refId);
    this.l1Cache.delete(refId);
    const entry = this.blobs.get(refId);
    if (entry) {
      this.totalBytes -= entry.bytes;
      this.blobs.delete(refId);
      return true;
    }
    return Boolean(h);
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
    return structuredClone([...this.handles.values()].filter((h) => includeEphemeral || !h.policy.ephemeral));
  }
}
