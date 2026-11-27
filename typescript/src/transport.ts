import { canonicalJson, contentHash } from "./canonical.js";
import type { CoreEnvelope, HardRail, ProfileDescriptor } from "./types.js";

export const CORE_PROFILE = "sxp:core/0.1";

export function negotiate0rttProfile(localSupported: string[], remoteSupported: string[]): ProfileDescriptor {
  const remoteSet = new Set(remoteSupported);
  for (const candidate of localSupported) {
    if (remoteSet.has(candidate)) return { active: candidate, supported: [...localSupported] };
  }
  return { active: CORE_PROFILE, supported: [...localSupported] };
}

export async function encodeNdjsonFrame(envelope: CoreEnvelope, railsCache?: Map<string, HardRail[]>): Promise<string> {
  let obj: Record<string, unknown> = { ...envelope };
  if (railsCache && envelope.rails.length > 0) {
    const rh = await contentHash(envelope.rails);
    if (railsCache.has(rh)) obj = { ...obj, rails: [{ $rails_ref: rh }] };
    else railsCache.set(rh, envelope.rails);
  }
  return canonicalJson(obj) + "\n";
}

export async function decodeNdjsonFrame(line: string, railsCache?: Map<string, HardRail[]>): Promise<CoreEnvelope> {
  const env = JSON.parse(line.trim()) as CoreEnvelope & { rails: Array<HardRail | { $rails_ref: string }> };
  if (railsCache && Array.isArray(env.rails) && env.rails.length === 1 && "$rails_ref" in env.rails[0]) {
    const rh = env.rails[0].$rails_ref;
    const cached = railsCache.get(rh);
    if (!cached) throw new Error(`Missing cached rails for ref ${rh}`);
    env.rails = cached;
  } else if (railsCache && Array.isArray(env.rails) && env.rails.length > 0) {
    railsCache.set(await contentHash(env.rails), env.rails as HardRail[]);
  }
  const { id, ...body } = env as CoreEnvelope;
  const expected = await contentHash(body);
  if (id && id !== expected) throw new Error(`Envelope integrity error: declared ${id} != computed ${expected}`);
  return { ...(env as CoreEnvelope), id: expected };
}
