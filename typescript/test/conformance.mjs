import assert from "node:assert/strict";
import fs from "node:fs";
import {
  AgentKernel, BudgetAccount, HandleStore, Reducer, SXPError, attenuateCapability, attenuateClearance,
  canonicalJson, checkFreshness, contentHash, decodeNdjsonFrame, encodeNdjsonFrame, negotiate0rttProfile, sha256Hex, signEnvelope,
} from "../dist/index.js";
import { handleInboundMcpJsonRpc, mapMcpAnnotationsToEffect, ToolHostAdapter, wrapMcpServer } from "../dist/bridges/index.js";
import { ResultProjection } from "../dist/policy.js";

const vectors = JSON.parse(fs.readFileSync(new URL("../../conformance/vectors.json", import.meta.url), "utf8"));
const hasCode = (code) => (error) => error instanceof SXPError && error.code === code;

const config = JSON.parse(fs.readFileSync(new URL("../../examples/ticket-projection.json", import.meta.url), "utf8"));
const projectionCases = JSON.parse(fs.readFileSync(new URL("../../conformance/result-projection.json", import.meta.url), "utf8"));
const projection = new ResultProjection(config);
for (const { result, expect } of projectionCases) {
  const decision = projection.explain(result);
  assert.equal(decision.allowed, expect !== null);
  if (expect === null) assert.throws(() => projection.project(result), hasCode("RESULT_PROJECTION_REJECTED"));
  else assert.deepEqual(projection.project(result), expect);
}
assert.throws(() => new ResultProjection({ ...config, version: true }), TypeError);
assert.throws(() => new ResultProjection({ ...config, fields: { x: { kind: "string" } } }), TypeError);

const projectedKernel = new AgentKernel();
const rpcFn = ({ method }) => {
  if (method === "tools/list") {
    return { result: { tools: [{ name: "lookup", annotations: { readOnlyHint: true } }] } };
  }
  if (method === "tools/call") return { result: projectionCases[0].result };
  return { result: { resources: [] } };
};
const projectedAdapter = new ToolHostAdapter(projectedKernel);
const tickets = await wrapMcpServer("tickets", { serverOrigin: "fixture", rpcFn, readOnlyTools: ["lookup"] });
await projectedAdapter.attach([tickets], { resultProjections: { "tickets.lookup": projection } });
const lookupOutcome = await projectedAdapter.invoke("tickets.lookup", {});
assert.equal(lookupOutcome.kind, "result");
assert.deepEqual(lookupOutcome.data, projectionCases[0].expect);
assert.ok(projectedKernel.store.getHandle(lookupOutcome.refId));
const { result: mcpResult } = await handleInboundMcpJsonRpc(projectedKernel, {
  id: 1, method: "tools/call", params: { name: "tickets.lookup" },
});
assert.deepEqual(mcpResult.structuredContent, projectionCases[0].expect);
assert.doesNotMatch(JSON.stringify(mcpResult), /private/);
const resource = await handleInboundMcpJsonRpc(projectedKernel, {
  id: 2, method: "resources/read", params: { uri: "sxp://ref/" + mcpResult._meta.sxp_ref_id },
});
assert.doesNotMatch(JSON.stringify(resource), /private/);
assert.match(JSON.stringify(resource), /T-42/);
await assert.rejects(() => wrapMcpServer("tickets", {
  serverOrigin: "fixture", rpcFn, resultProjections: { typo: projection },
}), /advertised/);

for (const c of vectors.canonical_hashing) {
  assert.equal(canonicalJson(c.input), c.expected_canonical, c.name);
  assert.equal(await contentHash(c.input), c.expected_hash, c.name);
}
const wire = vectors.wire_hmac;
assert.equal(await signEnvelope(wire.envelope, wire.secret), wire.signature);
const frame = await encodeNdjsonFrame(wire.envelope, undefined, wire.secret);
assert.equal((await decodeNdjsonFrame(frame, undefined, { signingSecret: wire.secret })).id, wire.envelope.id);
const freshness = vectors.wire_freshness;
for (const c of freshness.cases) {
  const check = () => checkFreshness(c.payload, freshness.window_ms, freshness.now_ms);
  if (c.expected === "ok") check();
  else assert.throws(check, hasCode(c.expected), c.name);
}
const ref = vectors.ref_policy_addressing;
const refV2 = vectors.ref_policy_addressing_v2;
const store = new HandleStore({ piiIdentityKey: Buffer.from(refV2.key_hex, "hex") });
assert.equal((await store.put(ref.payload, { policy: ref.policy, taint: ref.taint })).ref_id, refV2.expected_ref_id);
const masked = { ...ref.payload, nested: [{ mail: "[PII_REDACTED]" }] };
const legacy = { payload: masked, policy: ref.policy, taint: ref.taint, expires_at_ms: null };
assert.equal(`sha256:${await sha256Hex(`SXP-REF/1\n${canonicalJson(legacy)}`)}`, ref.expected_ref_id);
for (const c of vectors.l0_anti_spoofing) {
  const handle = await store.put(c.payload, { taint: c.taint, senderL0Hint: c.sender_l0_hint });
  if (c.expect_sender_hint_ignored) assert.notEqual(handle.l0_summary, c.sender_l0_hint, c.name);
  assert.ok(handle.unprojected_fields.length >= c.expect_min_unprojected_fields, c.name);
}
for (const c of vectors.capability_attenuation) {
  if (c.should_succeed) attenuateCapability(c.parent, c.child);
  else assert.throws(() => attenuateCapability(c.parent, c.child), hasCode("CAPABILITY_ESCALATION"), c.name);
}
for (const c of vectors.credential_binding) {
  if (c.should_succeed) assert.equal(attenuateCapability(c.parent, c.child).credential_ref, c.expected_credential_ref, c.name);
  else assert.throws(() => attenuateCapability(c.parent, c.child), hasCode("CAPABILITY_ESCALATION"), c.name);
}
for (const c of vectors.budget_reserve) {
  const budget = new BudgetAccount(c.limit);
  const consume = () => budget.checkAndConsume({ tokens: c.consume_tokens, teardown: c.teardown });
  if (c.should_succeed) consume();
  else assert.throws(consume, c.name);
}
for (const c of vectors.profile_negotiation) {
  assert.equal(negotiate0rttProfile(c.local, c.remote).active, c.expected_active, c.name);
}
for (const c of vectors.privacy_clearance) {
  if (c.should_succeed) attenuateClearance(c.parent, c.child);
  else assert.throws(() => attenuateClearance(c.parent, c.child), hasCode("PRIVACY_VIOLATION"), c.name);
}
for (const c of vectors.extractive_span_grounding) {
  const schema = Object.fromEntries(Object.entries(c.schema).map(([key, rule]) => [
    key, { ...rule, minValue: rule.min_value, maxValue: rule.max_value, maxLength: rule.max_length },
  ]));
  const reducer = new Reducer({ schema });
  const extract = () => reducer.extractSpans(c.source_text, () => c.spans);
  if (c.should_succeed) assert.deepEqual(extract().data, c.expected, c.name);
  else assert.throws(extract, (error) => error instanceof SXPError, c.name);
}
for (const c of vectors.hardrail_anti_evasion) {
  const kernel = new AgentKernel({
    rails: [{ id: c.name, kind: c.kind, description: c.name, params: { domains: c.domains, field: c.field, max: c.max, min_effect_rank: 0 } }],
  });
  kernel.registerTool({ name: "test", fn: (args) => args });
  const call = () => kernel.call("test", c.args);
  if (c.should_block) await assert.rejects(call, hasCode(`HARD_RAIL:${c.name}`), c.name);
  else await call();
}
for (const c of vectors.mcp_annotation_mapping) {
  assert.equal(mapMcpAnnotationsToEffect(c.annotations, c.default_mutating), c.expected_effect, c.name);
}

console.log("All shared conformance vectors passed against the compiled SXP TypeScript SDK.");
