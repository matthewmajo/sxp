import { canonicalJson, contentHash } from "./canonical.js";
import { SXPError } from "./types.js";
import { DEFAULT_MAX_NONCES, replayCapacityExceeded } from "./state.js";
import type { StateStore } from "./state.js";
import type { Clearance, CoreEnvelope, HardRail, ProfileDescriptor } from "./types.js";

export const CORE_PROFILE = "sxp:core/0.1";
export const MAX_FRAME_BYTES = 16 * 1024 * 1024;
export const MAX_RAILS_CACHE_ENTRIES = 256;

/**
 * Remembers envelope IDs for `ttlMs`: in memory by default (bounded by `maxEntries`), or in a `StateStore` to
 * survive restarts and share the window between workers (for example `FileStateStore`).
 *
 * With the default memory a check is synchronous. With a store it returns whatever the store returns, so await it.
 *
 * It never forgets an ID that is still inside `ttlMs`. Expired IDs are dropped first; if the window is still full of
 * live IDs it throws `REPLAY_CAPACITY_EXCEEDED` and records nothing, because evicting a live ID would let a captured
 * envelope be replayed. The sender retries with a new envelope.
 */
export class ReplayGuard {
  private readonly maxEntries: number;
  readonly ttlMs: number;
  private readonly store?: StateStore;
  private seen = new Map<string, number>();

  constructor(opts?: { maxEntries?: number; ttlMs?: number; store?: StateStore }) {
    this.maxEntries = opts?.maxEntries ?? DEFAULT_MAX_NONCES;
    if (!Number.isSafeInteger(this.maxEntries) || this.maxEntries < 1) throw new RangeError("maxEntries must be a positive integer.");
    this.ttlMs = opts?.ttlMs ?? 300_000;
    this.store = opts?.store;
  }

  checkAndRecord(envelopeId: string, nowMs = Date.now()): void | Promise<void> {
    if (this.store) {
      const reject = (): never => {
        throw new SXPError("REPLAY_DETECTED", `REPLAY_DETECTED: Duplicate envelope id ${envelopeId}`);
      };
      const marked = this.store.checkAndMarkNonce(envelopeId, { ttlMs: this.ttlMs, nowMs });
      if (typeof marked === "boolean") return marked ? undefined : reject();
      return marked.then((isNew) => (isNew ? undefined : reject()));
    }
    const cutoff = nowMs - this.ttlMs;
    for (const [id, ts] of this.seen) {
      if (ts >= cutoff) break;
      this.seen.delete(id);
    }
    if (this.seen.has(envelopeId)) {
      throw new SXPError("REPLAY_DETECTED", `REPLAY_DETECTED: Duplicate envelope id ${envelopeId}`);
    }
    if (this.seen.size >= this.maxEntries) throw replayCapacityExceeded();
    this.seen.set(envelopeId, nowMs);
  }
}

export const WIRE_HINT_TARGET = "SXP-Target";
export const WIRE_HINT_EFFECT = "SXP-Effect";
const MAX_WIRE_HINT_BYTES = 512;
const ENCODED_HINT_PREFIX = "=?base64?";
const ENCODED_HINT_SUFFIX = "?=";
const VISIBLE_ASCII = /^[\x21-\x7e]+$/;

/**
 * Header-safe form of a routing hint (`SXP-Target`, `SXP-Effect`), or `undefined` if it is too long to be useful.
 * Visible ASCII is sent as is; anything else, including a value that merely looks encoded, is base64 wrapped so a
 * hostile target name can never inject a header line.
 */
export function encodeWireHint(value: string): string | undefined {
  try {
    encodeURIComponent(value); // throws on a lone surrogate, which UTF-8 cannot carry faithfully
  } catch {
    return undefined;
  }
  const bytes = new TextEncoder().encode(value);
  if (bytes.byteLength > MAX_WIRE_HINT_BYTES) return undefined;
  const looksEncoded = value.startsWith(ENCODED_HINT_PREFIX) && value.endsWith(ENCODED_HINT_SUFFIX);
  if (!looksEncoded && VISIBLE_ASCII.test(value)) return value;
  return ENCODED_HINT_PREFIX + btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join("")) + ENCODED_HINT_SUFFIX;
}

export function decodeWireHint(header: string): string {
  // The encoder only ever emits visible ASCII, so anything else (spaces included) is malformed or a merged duplicate.
  if (header.length > 4 * MAX_WIRE_HINT_BYTES || !VISIBLE_ASCII.test(header)) throw new SXPError("INVALID_FRAME", "Malformed routing hint.");
  if (!header.startsWith(ENCODED_HINT_PREFIX) || !header.endsWith(ENCODED_HINT_SUFFIX)) return header;
  try {
    const encoded = header.slice(ENCODED_HINT_PREFIX.length, header.length - ENCODED_HINT_SUFFIX.length);
    const binary = atob(encoded);
    if (btoa(binary) !== encoded) throw new Error("non-canonical base64");
    return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(binary, (c) => c.charCodeAt(0)));
  } catch {
    throw new SXPError("INVALID_FRAME", "Malformed routing hint.");
  }
}

/**
 * Reject a request whose advisory routing headers disagree with its (already authenticated) envelope.
 * The headers sit outside the HMAC, so they are never trusted: they let a gateway route or rate-limit on target
 * and effect without parsing the body, and this check keeps the body from saying something else.
 */
export function checkWireHints(envelope: CoreEnvelope, hints: Record<string, string | undefined>): void {
  const expected: Array<[string, unknown]> = [[WIRE_HINT_TARGET, envelope.payload?.target], [WIRE_HINT_EFFECT, envelope.effect]];
  for (const [name, actual] of expected) {
    const hint = hints[name];
    if (hint !== undefined && hint !== actual) throw new SXPError("WIRE_HINT_MISMATCH", `${name} header does not match the request.`);
  }
}

/**
 * Reject a request whose `payload.iat_ms` is missing, malformed, or more than `windowMs` from now.
 * The window is symmetric, so a `ReplayGuard` must remember IDs for at least `2 * windowMs`:
 * nothing outside the window is accepted and nothing inside it twice.
 */
export function checkFreshness(payload: Record<string, unknown>, windowMs: number, nowMs = Date.now()): void {
  const iat = payload.iat_ms;
  if (typeof iat !== "number" || !Number.isSafeInteger(iat) || iat < 0 || Math.abs(nowMs - iat) > windowMs) {
    throw new SXPError("STALE_ENVELOPE", "Request iat_ms is missing, malformed or outside the freshness window.");
  }
}

function envelopeBody(env: Omit<CoreEnvelope, "id"> & { id?: string }): Record<string, unknown> {
  return {
    causal_parent: env.causal_parent,
    capability: env.capability,
    budget: env.budget,
    effect: env.effect,
    rails: env.rails,
    provenance: env.provenance,
    profile: env.profile,
    payload: env.payload,
  };
}

function toSecretBytes(secret: string | Uint8Array): Uint8Array<ArrayBuffer> {
  const src = typeof secret === "string" ? new TextEncoder().encode(secret) : secret;
  const buf = new ArrayBuffer(src.byteLength);
  const out = new Uint8Array(buf);
  out.set(src);
  return out;
}

export async function signEnvelope(
  envelope: Omit<CoreEnvelope, "id"> & { id?: string },
  secret: string | Uint8Array
): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    toSecretBytes(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await globalThis.crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(canonicalJson(envelopeBody(envelope)))
  );
  const hex = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `hmac-sha256:${hex}`;
}

export async function verifyEnvelope(
  envelope: Omit<CoreEnvelope, "id"> & { id?: string },
  secret: string | Uint8Array,
  signature: string
): Promise<boolean> {
  if (!signature || !signature.startsWith("hmac-sha256:")) return false;
  const hex = signature.slice("hmac-sha256:".length);
  if (!/^[0-9a-f]{64}$/i.test(hex)) return false;
  const sigBytes = new Uint8Array(new ArrayBuffer(32));
  for (let i = 0; i < 32; i++) sigBytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    toSecretBytes(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );
  return globalThis.crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes,
    new TextEncoder().encode(canonicalJson(envelopeBody(envelope)))
  );
}

export function negotiate0rttProfile(localSupported: string[], remoteSupported: string[]): ProfileDescriptor {
  const remoteSet = new Set(remoteSupported);
  for (const candidate of localSupported) {
    if (remoteSet.has(candidate)) return { active: candidate, supported: [...localSupported] };
  }
  return { active: CORE_PROFILE, supported: [...localSupported] };
}

export async function encodeNdjsonFrame(
  envelope: CoreEnvelope,
  railsCache?: Map<string, HardRail[]>,
  signingSecret?: string | Uint8Array
): Promise<string> {
  let obj: Record<string, unknown> = { ...envelope };
  if (signingSecret !== undefined) {
    obj = { ...obj, $sig: await signEnvelope(envelope, signingSecret) };
  }
  if (railsCache && envelope.rails.length > 0) {
    const rh = await contentHash(envelope.rails);
    if (railsCache.has(rh)) obj = { ...obj, rails: [{ $rails_ref: rh }] };
    else if (railsCache.size < MAX_RAILS_CACHE_ENTRIES) railsCache.set(rh, envelope.rails);
  }
  return canonicalJson(obj) + "\n";
}

export async function decodeNdjsonFrame(
  line: string,
  railsCache?: Map<string, HardRail[]>,
  opts?: {
    maxFrameBytes?: number;
    signingSecret?: string | Uint8Array;
    verifyFn?: (env: CoreEnvelope, sig: string) => boolean | Promise<boolean>;
  }
): Promise<CoreEnvelope> {
  const maxBytes = opts?.maxFrameBytes ?? MAX_FRAME_BYTES;
  if (new TextEncoder().encode(line).byteLength > maxBytes) {
    throw new SXPError("FRAME_TOO_LARGE", `NDJSON frame exceeds max size (${maxBytes} bytes).`);
  }
  const rawObj = JSON.parse(line.trim()) as Record<string, unknown>;
  if (rawObj === null || typeof rawObj !== "object" || Array.isArray(rawObj)) throw new SXPError("INVALID_FRAME", "Wire frame must contain an envelope object.");
  const wireSig = typeof rawObj.$sig === "string" ? rawObj.$sig : undefined;
  delete rawObj.$sig;
  const fields = ["id", "causal_parent", "capability", "budget", "effect", "rails", "provenance", "profile", "payload"];
  if (Object.keys(rawObj).length !== fields.length || fields.some((field) => !Object.hasOwn(rawObj, field))) {
    throw new SXPError("INVALID_FRAME", "Wire frame has missing or unexpected envelope fields.");
  }
  if ([rawObj.capability, rawObj.budget, rawObj.profile, rawObj.payload].some((field) => field === null || typeof field !== "object" || Array.isArray(field)) || !Array.isArray(rawObj.rails)) {
    throw new SXPError("INVALID_FRAME", "Wire envelope contains invalid field types.");
  }

  const env = rawObj as unknown as CoreEnvelope & { rails: Array<HardRail | { $rails_ref: string }> };
  let usedRef = false;
  if (railsCache && env.rails.length === 1 && env.rails[0] && typeof env.rails[0] === "object" && "$rails_ref" in env.rails[0]) {
    const rh = env.rails[0].$rails_ref;
    const cached = railsCache.get(rh);
    if (!cached) throw new SXPError("INVALID_FRAME", `Missing cached rails for ref ${rh}`);
    env.rails = cached;
    usedRef = true;
  }
  const { id, ...body } = env as CoreEnvelope;
  const expected = await contentHash(body);
  if (id !== expected) throw new SXPError("INVALID_FRAME", "Envelope integrity error: declared ID does not match the wire body.");
  const fullEnv: CoreEnvelope = { ...(env as CoreEnvelope), id: expected };

  if (opts?.signingSecret !== undefined) {
    if (!wireSig || !(await verifyEnvelope(fullEnv, opts.signingSecret, wireSig))) {
      throw new SXPError("INVALID_ENVELOPE_SIGNATURE", "INVALID_ENVELOPE_SIGNATURE: Wire envelope failed HMAC verification.");
    }
  }
  if (opts?.verifyFn) {
    if (!wireSig || !(await opts.verifyFn(fullEnv, wireSig))) {
      throw new SXPError("INVALID_ENVELOPE_SIGNATURE", "INVALID_ENVELOPE_SIGNATURE: Wire envelope failed verifier check.");
    }
  }
  if (railsCache && !usedRef && Array.isArray(fullEnv.rails) && fullEnv.rails.length > 0 && railsCache.size < MAX_RAILS_CACHE_ENTRIES) {
    railsCache.set(await contentHash(fullEnv.rails), fullEnv.rails);
  }
  return fullEnv;
}

export interface FetchLikeRequest {
  readonly body: ReadableStream<Uint8Array<ArrayBuffer>> | null;
  readonly headers: { get(name: string): string | null };
}

export interface FetchLikeResponse extends FetchLikeRequest {
  readonly status: number;
  text(): Promise<string>;
}

function limitBytes(maxBytes: number): TransformStream<Uint8Array<ArrayBuffer>, Uint8Array<ArrayBuffer>> {
  let bytes = 0;
  return new TransformStream({
    transform(chunk, controller) {
      bytes += chunk.byteLength;
      if (bytes > maxBytes) throw new SXPError("FRAME_TOO_LARGE", "HTTP body exceeds the frame limit.");
      controller.enqueue(chunk);
    },
  });
}

export async function readFrame(message: FetchLikeRequest, limit: number, decompressRequest = false): Promise<string> {
  const { body, headers } = message;
  if (!body) throw new SXPError("INVALID_FRAME", "A streaming body is required.");
  if (Number(headers.get("content-length")) > limit) {
    await body.cancel();
    throw new SXPError("FRAME_TOO_LARGE", "HTTP body exceeds the frame limit.");
  }
  const encoding = headers.get("content-encoding")?.toLowerCase();
  let stream = body.pipeThrough(limitBytes(limit));
  if (decompressRequest && encoding && encoding !== "identity") {
    if (encoding !== "deflate") {
      await stream.cancel();
      throw new SXPError("INVALID_FRAME", "Unsupported content encoding.");
    }
    stream = stream.pipeThrough(new DecompressionStream("deflate")).pipeThrough(limitBytes(limit));
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(await new Response(stream).arrayBuffer());
}

export interface EnvelopeKernelLike {
  stateStore?: StateStore;
  readonly supportedProfiles: string[];
  handleEnvelope(
    envelopeOrLine: CoreEnvelope | string,
    opts?: {
      signingSecret?: string | Uint8Array;
      replayGuard?: ReplayGuard;
      callerClearance?: Clearance;
      railsCache?: Map<string, HardRail[]>;
      freshnessWindowMs?: number;
      wireHints?: Record<string, string>;
    }
  ): Promise<CoreEnvelope>;
}

export function createSxpFetchHandler(
  kernel: EnvelopeKernelLike,
  opts?: {
    serverProfile?: boolean;
    signingSecret?: string | Uint8Array;
    replayGuard?: ReplayGuard;
    callerClearance?: Clearance;
    railsCache?: Map<string, HardRail[]>;
    allowUnsigned?: boolean;
    maxFrameBytes?: number;
    freshnessWindowMs?: number;
  }
): (req: FetchLikeRequest) => Promise<Response> {
  const limit = opts?.maxFrameBytes ?? MAX_FRAME_BYTES;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_FRAME_BYTES) throw new RangeError("Invalid frame limit.");
  const secret = opts?.signingSecret;
  if (secret?.length === 0 || (secret === undefined && !opts?.allowUnsigned)) {
    throw new Error("Provide a wire signing secret or explicitly enable unsigned requests.");
  }
  const windowMs = opts?.freshnessWindowMs;
  if (windowMs !== undefined && (!Number.isSafeInteger(windowMs) || windowMs < 1)) {
    throw new RangeError("freshnessWindowMs must be a positive integer.");
  }
  const guard = opts?.replayGuard ?? new ReplayGuard({ store: opts?.serverProfile ? kernel.stateStore : undefined, ttlMs: Math.max(300_000, 2 * (windowMs ?? 0)) });
  if (windowMs !== undefined && guard.ttlMs < 2 * windowMs) {
    throw new RangeError("The ReplayGuard must remember IDs for at least twice the freshness window.");
  }
  const railsCache = opts?.railsCache ?? new Map<string, HardRail[]>();
  return async (req: FetchLikeRequest): Promise<Response> => {
    try {
      const line = await readFrame(req, limit, true);
      const wireHints: Record<string, string> = {};
      for (const name of [WIRE_HINT_TARGET, WIRE_HINT_EFFECT]) {
        const value = req.headers.get(name);
        if (value !== null) wireHints[name] = decodeWireHint(value);
      }
      const reply = await kernel.handleEnvelope(line, {
        signingSecret: opts?.signingSecret,
        replayGuard: guard,
        callerClearance: opts?.callerClearance,
        railsCache,
        freshnessWindowMs: windowMs,
        wireHints,
      });
      // Independent HTTP clients do not share the receiver's rails cache.
      const body = await encodeNdjsonFrame(reply, undefined, opts?.signingSecret);
      if (new TextEncoder().encode(body).byteLength > limit) throw new SXPError("FRAME_TOO_LARGE", "Reply exceeds the frame limit.");
      return new Response(body, { headers: {
        "content-type": "application/x-sxp-ndjson+json",
        "x-sxp-profiles": kernel.supportedProfiles.join(","),
      } });
    } catch (err) {
      const code = err instanceof SXPError ? err.code : "INVALID_FRAME";
      // Every other wire error is the sender's fault (400). A full replay window is the receiver's: retry later.
      return Response.json({ error: { code } }, { status: code === "FRAME_TOO_LARGE" ? 413 : code === "REPLAY_CAPACITY_EXCEEDED" ? 503 : 400 });
    }
  };
}

export class SxpHttpClient {
  readonly endpointUrl: string;
  readonly supportedProfiles: string[];
  private readonly signingSecret?: string | Uint8Array;
  private readonly fetchFn: (url: string, init: RequestInit) => Promise<FetchLikeResponse>;
  private readonly railsCache = new Map<string, HardRail[]>();

  constructor(
    endpointUrl: string,
    opts?: {
      supportedProfiles?: string[];
      signingSecret?: string | Uint8Array;
      fetchFn?: (url: string, init: RequestInit) => Promise<FetchLikeResponse>;
    }
  ) {
    const parsed = new URL(endpointUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Only http:// and https:// URLs are permitted (got ${endpointUrl}).`);
    }
    this.endpointUrl = endpointUrl;
    this.supportedProfiles = opts?.supportedProfiles ?? [CORE_PROFILE];
    this.signingSecret = opts?.signingSecret;
    const defaultFetch = globalThis.fetch;
    if (!opts?.fetchFn && !defaultFetch) throw new Error("No fetch implementation available.");
    this.fetchFn = opts?.fetchFn ?? defaultFetch!;
  }

  async sendAndReceive(envelope: CoreEnvelope): Promise<{ reply: CoreEnvelope; profile: ProfileDescriptor }> {
    const body = await encodeNdjsonFrame(envelope, undefined, this.signingSecret);
    if (envelope.rails.length && this.railsCache.size < MAX_RAILS_CACHE_ENTRIES) {
      this.railsCache.set(await contentHash(envelope.rails), structuredClone(envelope.rails));
    }
    const headers: Record<string, string> = {
      "Content-Type": "application/x-sxp-ndjson+json",
      "X-SXP-Profiles": this.supportedProfiles.join(","),
    };
    if (this.signingSecret !== undefined) {
      headers["X-SXP-Signature"] = await signEnvelope(envelope, this.signingSecret);
    }
    const target = envelope.payload?.target;
    const hints: Array<[string, unknown]> = [[WIRE_HINT_TARGET, typeof target === "string" ? target : undefined], [WIRE_HINT_EFFECT, envelope.effect]];
    for (const [name, value] of hints) {
      const hint = typeof value === "string" && value ? encodeWireHint(value) : undefined;
      if (hint !== undefined) headers[name] = hint;
    }
    const resp = await this.fetchFn(this.endpointUrl, { method: "POST", headers, body });
    const text = await readFrame(resp, MAX_FRAME_BYTES);
    if (resp.status >= 400) {
      throw new Error(`SXP HTTP error ${resp.status}: ${text}`);
    }
    const remoteHdr = resp.headers.get("x-sxp-profiles") ?? CORE_PROFILE;
    const remoteProfiles = remoteHdr.split(",").map((s) => s.trim()).filter(Boolean);
    const reply = await decodeNdjsonFrame(text, this.railsCache, { signingSecret: this.signingSecret });
    if (reply.causal_parent !== envelope.id) throw new SXPError("INVALID_REPLY", "Reply does not match the request.");
    return { reply, profile: negotiate0rttProfile(this.supportedProfiles, remoteProfiles) };
  }
}
