import { canonicalJson, sha256Hex } from "../canonical.js";
import { NotCommittedError, type EffectClass } from "../types.js";

export class PinMismatch extends NotCommittedError {
  override readonly code = "PIN_MISMATCH";
  constructor(component: string) { super("MCP pin mismatch (" + component + ").", "Run: sxp pin <config>"); }
}
export async function contractHashes(tool: Record<string, unknown>) {
  const contract = { name: tool.name, description: tool.description ?? "", inputSchema: tool.inputSchema, annotations: tool.annotations ?? {} };
  if (typeof contract.name !== "string" || typeof contract.description !== "string" ||
      [contract.inputSchema, contract.annotations].some(v => !v || typeof v !== "object" || Array.isArray(v))) throw new PinMismatch("invalid contract");
  const digest = (domain: string, fields: object) => sha256Hex(canonicalJson({ domain, ...fields }));
  return {
    hash_alg: "sha256" as const,
    contract_sha256: await digest("sxp-tool-contract-v1", contract),
    description_sha256: await digest("sxp-tool-description-v1", { value: contract.description }),
    schema_sha256: await digest("sxp-tool-schema-v1", { value: contract.inputSchema }),
    annotations_sha256: await digest("sxp-tool-annotations-v1", { value: contract.annotations }),
  };
}
export type ContractPin = Awaited<ReturnType<typeof contractHashes>> & { effect: EffectClass };
export interface Pins { version: 1; servers: Record<string, Record<string, ContractPin>>; skills: Record<string, unknown> }
export async function verifyContract(tool: Record<string, unknown>, pin: ContractPin, allowedAlgs: readonly string[] = ["sha256"]) {
  if (pin?.hash_alg !== "sha256" || !allowedAlgs.includes(pin.hash_alg)) throw new PinMismatch("hash_alg");
  const actual = await contractHashes(tool);
  const changed = (Object.keys(actual) as Array<keyof typeof actual>).filter(key => actual[key] !== pin[key]);
  if (changed.length) throw new PinMismatch(changed.map(k => k.replace("_sha256", "")).join(", "));
}
