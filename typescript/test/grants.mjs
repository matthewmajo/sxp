import assert from "node:assert/strict";
import { readFile, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AgentKernel } from "../dist/kernel.js";
import { mint, attenuate, verify, authorize } from "../dist/grants.js";
import { FileStateStore } from "../dist/state.js";
const vectors = JSON.parse(await readFile(new URL("../../conformance/vectors.json", import.meta.url)));
for (const v of vectors.mission_grants) {
  const key = Buffer.from(v.key_hex, "hex");
  let grant = await mint(key, v.identity);
  for (const [i, step] of v.chain.entries()) {
    if (i) grant = await attenuate(grant, step.caveats.at(-1));
    assert.deepEqual(grant, step);
  }
  for (const c of v.checks) {
    const check = async () => {
      let token = structuredClone(grant);
      if (c.append) token = await attenuate(token, c.append);
      if (c.extra) token.caveats.push(c.extra);
      token.sig = c.sig ?? token.sig;
      const bounds = await verify(token, key, {aud: "provider", mission_id: "mission-1", now: c.now ?? 1000});
      authorize(bounds, c.tool ?? "app.read", "read", "local-runtime", ["src/a.ts"]);
    };
    if (c.accepted) await check(); else await assert.rejects(check, {code: "INVALID_GRANT"});
  }
}
const dir = await mkdtemp(join(tmpdir(), "sxp-grant-"));
try {
  const key = Buffer.from("test");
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
