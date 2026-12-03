import { canonicalJson } from "./canonical.js";
import { EFFECT_RANK, SXPError, type EffectClass } from "./types.js";

export interface Caveat {
  exp?: number; max_spend_usd?: number; require_preview_above_usd?: number; max_effect?: EffectClass;
  tools?: string[]; allowed_paths?: string[]; allowed_substrates?: string[];
}
type Identity = { grant_id: string; mission_id: string; aud: string };
export interface Grant extends Identity { alg: string; kid: string; sig: string; caveats: Caveat[] }
export interface GrantBounds {
  grantId: string; ceilingMicros: number; previewMicros: number; maxEffect: EffectClass; caveats: Caveat[];
}
/** Verify a JSON grant, including its algorithm and key ID, under host policy. */
export type GrantVerifier = (grant: Grant) => GrantBounds | Promise<GrantBounds>;
function invalid(reason: string): never { throw new SXPError("INVALID_GRANT", reason); }
export function micros(amount: unknown): number {
  if (typeof amount !== "number" || amount < 0 || !Number.isFinite(amount)) invalid("Invalid USD amount");
  const integer = Math.round(amount * 1e6);
  if (!Number.isSafeInteger(integer) || integer / 1e6 !== amount) invalid("USD amount must fit safe integer microdollars");
  return integer;
}
function pathOk(path: string) {
  return typeof path === "string" && !/[\\:\x00]/.test(path) && path.split("/").every(p => !!p && p !== "." && p !== "..");
}
function caveat(c: Caveat) {
  if (!c || typeof c !== "object" || Array.isArray(c) || !Object.keys(c).length) invalid("Malformed caveat");
  for (const [key, value] of Object.entries(c)) {
    if (["tools", "allowed_paths", "allowed_substrates"].includes(key)) {
      if (!Array.isArray(value) || value.length > 256 || value.some(x => typeof x !== "string" || !x || [...x].length > 512 ||
          (key === "allowed_paths" && !pathOk(x)))) invalid("Invalid list caveat");
    } else if (key === "exp") {
      if (!Number.isSafeInteger(value) || value < 0) invalid("Invalid expiry");
    } else if (key === "max_effect") {
      if (typeof value !== "string" || !Object.hasOwn(EFFECT_RANK, value)) invalid("Invalid effect");
    } else if (["max_spend_usd", "require_preview_above_usd"].includes(key)) micros(value);
    else invalid("Unknown caveat");
  }
}
function identity(g: Identity) {
  const result = { grant_id: g.grant_id, mission_id: g.mission_id, aud: g.aud };
  if (Object.values(result).some(v => typeof v !== "string" || !v || [...v].length > 512)) invalid("Invalid identity");
  return result;
}
function structure(g: Grant) {
  if (!g || typeof g !== "object" || Object.keys(g).sort().join(",") !== "alg,aud,caveats,grant_id,kid,mission_id,sig"
      || g.alg !== "hmac-sha256" || typeof g.kid !== "string" || !g.kid
      || typeof g.sig !== "string" || !/^[a-f0-9]{64}$/.test(g.sig) || !Array.isArray(g.caveats) || g.caveats.length > 64) invalid("Malformed grant");
  identity(g); g.caveats.forEach(caveat);
}
export function fromHex(sig: string) { return Uint8Array.from(sig.match(/../g)!, pair => parseInt(pair, 16)); }
export async function mac(key: Uint8Array, payload: Record<string, unknown>): Promise<string> {
  if (!(key instanceof Uint8Array) || key.byteLength < 32) invalid("MAC key must contain at least 32 bytes");
  const { createHmac } = await import("node:crypto");
  return createHmac("sha256", key).update(canonicalJson(payload)).digest("hex");
}
export function sameMac(a: string, b: string) {
  if (a.length !== 64 || b.length !== 64) return false;
  let diff = 0;
  for (let i = 0; i < 64; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
export async function mint(rootKey: Uint8Array, id: Identity, {alg = "hmac-sha256", kid = "default"} = {}): Promise<Grant> {
  if (alg !== "hmac-sha256" || typeof kid !== "string" || !kid) invalid("Invalid grant algorithm or key ID");
  const fields = {...identity(id), alg, kid};
  return {...fields, caveats: [], sig: await mac(rootKey, {domain: "sxp-grant-v1", ...fields})};
}
export async function attenuate(grant: Grant, c: Caveat): Promise<Grant> {
  grant = structuredClone(grant); c = structuredClone(c);
  structure(grant); caveat(c);
  if (grant.caveats.length >= 64) invalid("Too many caveats");
  for (const prev of grant.caveats) {
    for (const k of ["exp", "max_spend_usd", "require_preview_above_usd"] as const)
      if (c[k] !== undefined && prev[k] !== undefined && c[k]! > prev[k]!) invalid("Attenuation widens " + k);
    if (c.max_effect && prev.max_effect && EFFECT_RANK[c.max_effect] > EFFECT_RANK[prev.max_effect]) invalid("Attenuation widens effect");
  }
  return {...grant, caveats: [...grant.caveats, c], sig: await mac(fromHex(grant.sig), {domain: "sxp-grant-caveat-v1", alg: grant.alg, kid: grant.kid, caveat: c})};
}
export async function verify(g: Grant, rootKey: Uint8Array | undefined, opts: {aud: string; mission_id: string; now?: number;
  allowedAlgs?: readonly string[]; keyRing?: Readonly<Record<string, Uint8Array>>}): Promise<GrantBounds> {
  g = structuredClone(g); structure(g);
  const {alg, kid} = g;
  const allowedAlgs = opts.allowedAlgs ?? ["hmac-sha256"];
  if (!Array.isArray(allowedAlgs) || !allowedAlgs.includes(alg)) invalid("Grant algorithm disallowed");
  const ring = opts.keyRing;
  const key = ring ? (Object.hasOwn(ring, kid) ? ring[kid] : undefined) : (kid === "default" ? rootKey : undefined);
  if (!(key instanceof Uint8Array) || key.byteLength < 32) invalid("Unknown grant key ID or key shorter than 32 bytes");
  let {sig} = await mint(key, g, {alg, kid});
  for (const c of g.caveats) sig = await mac(fromHex(sig), {domain: "sxp-grant-caveat-v1", alg, kid, caveat: c});
  if (!sameMac(sig, g.sig) || opts.aud !== g.aud || opts.mission_id !== g.mission_id) invalid("Signature, audience or mission mismatch");
  const bounds: GrantBounds = {grantId: g.grant_id, ceilingMicros: Number.MAX_SAFE_INTEGER,
    previewMicros: Number.MAX_SAFE_INTEGER, maxEffect: "irreversible", caveats: g.caveats};
  for (const c of g.caveats) {
    if (c.exp !== undefined && (opts.now ?? Date.now()/1000) >= c.exp) invalid("Expired grant");
    if (c.max_effect && EFFECT_RANK[c.max_effect] < EFFECT_RANK[bounds.maxEffect]) bounds.maxEffect = c.max_effect;
    if (c.max_spend_usd !== undefined) bounds.ceilingMicros = Math.min(bounds.ceilingMicros, micros(c.max_spend_usd));
    if (c.require_preview_above_usd !== undefined) bounds.previewMicros = Math.min(bounds.previewMicros, micros(c.require_preview_above_usd));
  }
  return bounds;
}
export function matches(pattern: string, text: string): boolean {
  const p = [...pattern], t = [...text];
  let i = 0, j = 0, star = -1, retry = 0;
  while (j < t.length) {
    if (i < p.length && p[i] === "*") { star = i++; retry = j; }
    else if (i < p.length && (p[i] === "?" || p[i] === t[j])) { i++; j++; }
    else if (star >= 0) { i = star + 1; j = ++retry; }
    else return false;
  }
  while (p[i] === "*") i++;
  return i === p.length;
}
export function authorize(b: GrantBounds, tool: string, effect: EffectClass, substrate: string, paths?: string[]) {
  if (EFFECT_RANK[effect] > EFFECT_RANK[b.maxEffect]) invalid("Effect exceeds grant");
  for (const c of b.caveats) {
    if (c.tools && !c.tools.some(p => matches(p, tool))) invalid("Tool outside grant");
    if (c.allowed_substrates && !c.allowed_substrates.includes(substrate)) invalid("Substrate outside grant");
    if (c.allowed_paths && (!Array.isArray(paths) || !paths.every(path => pathOk(path) && c.allowed_paths!.some(p =>
      matches(p, path) || (!/[*?]/.test(p) && path.startsWith(p + "/")))))) invalid("Path outside grant or missing host path inventory");
  }
}
