function compareKeys(left: string, right: string): number {
  const a = [...left], b = [...right];
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    const difference = a[i].codePointAt(0)! - b[i].codePointAt(0)!;
    if (difference) return difference;
  }
  return a.length - b.length;
}

function canonicalString(value: string): string {
  if (/[\uD800-\uDFFF]/u.test(value)) throw new Error("Invalid Unicode string in canonical JSON.");
  return JSON.stringify(value);
}

export function canonicalJson(value: unknown): string {
  if (typeof value === "string") return canonicalString(value);
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error("Non-finite numbers are not allowed in canonical JSON.");
    }
    const serialized = JSON.stringify(value);
    if (serialized === undefined) throw new Error("Unsupported canonical JSON value.");
    return serialized;
  }
  if (Array.isArray(value)) return "[" + Array.from(value, (item) => canonicalJson(item ?? null)).join(",") + "]";
  const obj = value as Record<string, unknown>;
  return (
    "{" +
    Object.keys(obj)
      .sort(compareKeys)
      .filter((k) => obj[k] !== undefined)
      .map((k) => canonicalString(k) + ":" + canonicalJson(obj[k]))
      .join(",") +
    "}"
  );
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function contentHash(value: unknown): Promise<string> {
  return "sha256:" + (await sha256Hex(canonicalJson(value)));
}
