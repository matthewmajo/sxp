import { canonicalJson, sha256Hex } from "../canonical.js";
import { mac, micros, sameMac } from "../grants.js";
import { CLASSIFICATION_RANK, SXPError } from "../types.js";
export const PREVIEW = "sxp-preview-lease-v1", TRANSFER = "sxp-transfer-v1";
type Domain = typeof PREVIEW | typeof TRANSFER;
type Fields = Record<string, unknown>;
type VerificationOptions = {allowedAlgs?: readonly string[]; keyRing?: Readonly<Record<string, Uint8Array>>};
export function digest(domain: string, fields: Fields) { return sha256Hex(canonicalJson({domain, ...fields})); }
function invalid(): never { throw new SXPError("INVALID_DESCRIPTOR", "Invalid, mismatched or expired descriptor"); }

export async function sign(key: Uint8Array, domain: Domain, fields: Fields, now = Date.now()/1000,
  {alg = "hmac-sha256", kid = "default"} = {}): Promise<Fields> {
  if (alg !== "hmac-sha256" || typeof kid !== "string" || !kid || !(key instanceof Uint8Array) || key.byteLength < 32) invalid();
  fields = structuredClone(fields);
  const names = domain === PREVIEW ? ["lease_id", "grant_id", "principal", "tool", "args_sha256", "quoted_cost_usd", "idempotency_key", "exp"]
    : ["grant_id", "content_sha256", "policy", "allowed_origins", "exp"];
  if (Object.keys(fields).length !== names.length || names.some(k => !Object.hasOwn(fields, k)) ||
      !Number.isSafeInteger(fields.exp) || !(now < Number(fields.exp) && Number(fields.exp) <= now + 300)) invalid();
  const hash = fields[domain === PREVIEW ? "args_sha256" : "content_sha256"];
  if (typeof hash !== "string" || !/^[a-f0-9]{64}$/.test(hash)) invalid();
  const strings = domain === PREVIEW ? ["lease_id", "principal", "tool", "idempotency_key"] : [];
  if (domain === TRANSFER || fields.grant_id !== null) strings.push("grant_id");
  if (strings.some(k => typeof fields[k] !== "string" || !(fields[k] as string).length || (fields[k] as string).length > 1024)) invalid();
  if (domain === TRANSFER) {
    const policy = fields.policy as Fields;
    if (!policy || typeof policy !== "object" || !Object.hasOwn(CLASSIFICATION_RANK, String(policy.classification ?? "internal"))) invalid();
    if (!Array.isArray(fields.allowed_origins) || !fields.allowed_origins.length ||
        fields.allowed_origins.some(v => typeof v !== "string" || !/^https:\/\/[A-Za-z0-9.-]+(:[0-9]+)?$/.test(v))) invalid();
  } else micros(fields.quoted_cost_usd);
  const signed = {...fields, alg, kid};
  return {...signed, mac: await mac(key, {domain, ...signed})};
}
export async function verifySigned(key: Uint8Array | undefined, domain: Domain, token: Fields, now = Date.now()/1000,
  {allowedAlgs = ["hmac-sha256"], keyRing}: VerificationOptions = {}) {
  if (!token || typeof token !== "object" || Array.isArray(token)) invalid();
  const {mac: provided, alg, kid, ...fields} = structuredClone(token);
  if (alg !== "hmac-sha256" || !Array.isArray(allowedAlgs) || !allowedAlgs.includes(alg) || typeof kid !== "string" || !kid) invalid();
  const selected = keyRing ? (Object.hasOwn(keyRing, kid) ? keyRing[kid] : undefined) : (kid === "default" ? key : undefined);
  if (!(selected instanceof Uint8Array) || selected.byteLength < 32) invalid();
  const expected = await sign(selected, domain, fields, now, {alg, kid});
  if (typeof provided !== "string" || !sameMac(provided, String(expected.mac))) invalid();
  return {...fields, alg, kid} as Fields;
}
export function signTransferDescriptor(key: Uint8Array, fields: Fields, now?: number, opts?: {alg?: string; kid?: string}) {
  return sign(key, TRANSFER, fields, now, opts);
}
export async function verifyTransferDescriptor(key: Uint8Array | undefined, token: Fields,
  opts: VerificationOptions & {grantId: string; origin: string; now?: number}) {
  const fields = await verifySigned(key, TRANSFER, token, opts.now, opts);
  if (fields.grant_id !== opts.grantId || !(fields.allowed_origins as string[]).includes(opts.origin)) invalid();
  return fields;
}
