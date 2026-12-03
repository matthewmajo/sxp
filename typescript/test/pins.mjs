import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createGuardedKernel, contractHashes } from "../dist/bridges/index.js";
import { verifyContract } from "../dist/bridges/pins.js";
const vectors = JSON.parse(await readFile(new URL("../../conformance/vectors.json", import.meta.url)));
for (const {tool, expected: digests} of vectors.tool_contracts) {
  const expected = {...digests, hash_alg:vectors.crypto_agility.pin_hash_alg};
  assert.deepEqual(await contractHashes(tool), expected);
  for (const alg of vectors.crypto_agility.reject_pin_hash_algs) {
    const pin = {...expected, hash_alg:alg};
    if (alg === null) delete pin.hash_alg;
    await assert.rejects(verifyContract(tool, pin), {code:"PIN_MISMATCH"});
  }
  await assert.rejects(verifyContract(tool, expected, []), {code:"PIN_MISMATCH"});
  let current = tool, calls = 0;
  const rpcFactory = () => async req => {
    if (req.method === "tools/list") return {result: {tools: [current]}};
    assert.equal(req.method, "tools/call"); calls++;
    return {result: {content: []}};
  };
  const pins = {version: 1, skills: {}, servers: {app: {lookup: {...expected, effect: "read"}}}};
  const k = await createGuardedKernel({mcpServers: {app: {}}}, {pins, rpcFactory});
  await k.call("app.lookup", {id: "x"});
  for (const [field, delta, part] of [["description", "modified", "description"], ["inputSchema", {}, "schema"], ["annotations", {destructiveHint: true}, "annotations"]]) {
    current = {...tool, [field]: delta};
    await assert.rejects(k.call("app.lookup", {}), err => err.code === "PIN_MISMATCH" && err.message.includes(part));
  }
  assert.equal(calls, 1);
}
