import assert from "node:assert/strict";
import { readFile, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AgentKernel } from "../dist/kernel.js";
import { mint, attenuate, verify, authorize } from "../dist/grants.js";
import { FileStateStore } from "../dist/state.js";
const vectors = JSON.parse(await readFile(new URL("../../conformance/vectors.json", import.meta.url)));
const agility = vectors.crypto_agility;
const {alg, kid} = agility;
const rotated = Buffer.from(agility.key_hex, "hex"), ring = {default:rotated, [kid]:rotated};
for (const v of vectors.mission_grants) {
  await assert.rejects(verify(v.chain.at(-1), rotated, v.identity), {code:"INVALID_GRANT"});
  await assert.rejects(mint(Buffer.from(v.key_hex, "hex"), v.identity), {code:"INVALID_GRANT"});
  let grant = await mint(rotated, v.identity, {alg, kid});
  for (const [i, step] of v.chain.entries()) {
    if (i) grant = await attenuate(grant, step.caveats.at(-1));
    assert.deepEqual(grant, {...step, alg, kid, sig:agility.grant_chain[i]});
  }
  for (const c of v.checks) {
    const check = async () => {
      let token = structuredClone(grant);
      if (c.append) token = await attenuate(token, c.append);
      if (c.extra) token.caveats.push(c.extra);
      token.sig = c.extra ? agility.unknown_caveat_sig : c.sig ?? token.sig;
      const bounds = await verify(token, undefined, {...v.identity, keyRing:ring, now:c.now ?? 1000});
      authorize(bounds, c.tool ?? "app.read", "read", "local-runtime", ["src/a.ts"]);
    };
    if (c.accepted) await check(); else await assert.rejects(check, {code: "INVALID_GRANT"});
  }
  for (const c of agility.reject) {
    const token = {...grant, ...c.fields};
    delete token[c.omit];
    const keyRing = {...ring, [kid]:rotated.subarray(0, c.key_bytes ?? rotated.length)};
    await assert.rejects(verify(token, undefined,
      {...v.identity, keyRing, allowedAlgs:c.allowed_algs, now:1000}), {code:"INVALID_GRANT"}, c.name);
  }
}
const dir = await mkdtemp(join(tmpdir(), "sxp-grant-"));
try {
  const key = Buffer.alloc(32, "g");
  const grant = await attenuate(await mint(key, {grant_id: "g", aud: "a", mission_id: "m"}), {max_spend_usd: 3});
  const run = async () => {
    const k = new AgentKernel({stateStore: new FileStateStore(dir), grantVerifier: g => verify(g, key, {aud: "a", mission_id: "m"})});
    k.registerTool({name: "lookup", fn: () => "ok"});
    return k.call("lookup", {amount: 1}, {grant});
  };
  const results = await Promise.allSettled(Array.from({length: 5}, run));
  assert.equal(results.filter(x => x.status === "fulfilled").length, 3);
  assert.ok(results.filter(x => x.status === "rejected").every(x => x.reason.code === "HARD_RAIL:mission_grant"));
} finally { await rm(dir, {recursive: true, force: true}); }
