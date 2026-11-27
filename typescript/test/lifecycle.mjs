import assert from "node:assert/strict";
import { deflateSync } from "node:zlib";
import { AgentKernel, createSxpFetchHandler } from "../dist/index.js";
import { A2ABridge } from "../dist/bridges/index.js";

const realNow = Date.now;
let now = realNow();
Date.now = () => now;
try {
  const kernel = new AgentKernel();
  let calls = 0;
  kernel.registerTool({ name: "echo", outputPolicy: { classification: "public" }, fn: (args) => { calls++; return args; } });
  const limited = new AgentKernel({ budget: { wall_ms: 60_000 } });
  limited.registerTool({ name: "echo", fn: (args) => args });
  now += 120_000;
  const callInbound = (k) => k.callInbound("test", "session", "echo", {}, { capability: k.capability, preview: false });
  assert.ok((await callInbound(kernel)).handle);
  await assert.rejects(() => callInbound(limited), { code: "BUDGET_EXHAUSTED" });

  const bridge = new A2ABridge(kernel, { maxTasks: 1, retentionMs: 1000 });
  const send = (id) => bridge.handleJsonRpc({ method: "SendMessage", params: {
    message: { messageId: id, role: "ROLE_USER", parts: [{ text: "example" }] },
  } });
  const { task } = (await send("one")).result;
  assert.equal((await send("two")).error.code, -32000);
  kernel.store.purge(task.artifacts[0].metadata.sxp_ref_id);
  assert.deepEqual((await send("one")).result.task.artifacts, []);
  now += 1000;
  assert.equal((await bridge.handleJsonRpc({ method: "GetTask", params: { id: task.id } })).error.code, -32001);
  assert.notEqual((await send("one")).result.task.id, task.id);

  const retry = new AgentKernel({ budget: {} });
  retry.registerTool({ name: "echo", fn: (args) => { calls++; return args; } });
  const keyed = () => retry.call("echo", {}, { idempotencyKey: "one" });
  const start = calls;
  const first = await keyed();
  first.handle.ref_id = "modified by caller";
  const replay = await keyed();
  assert.equal(replay.idempotentReplay, true);
  assert.notEqual(replay.handle.ref_id, first.handle.ref_id);
  retry.store.purge(replay.handle.ref_id);
  await assert.rejects(keyed, { code: "IDEMPOTENCY_RESULT_UNAVAILABLE" });
  assert.equal(calls, start + 1);
  now += 300_000;
  assert.equal((await keyed()).idempotentReplay, undefined);
  assert.equal(calls, start + 2);

  const approval = new AgentKernel({ rails: [] });
  approval.registerTool({ name: "review", requiresHumanApproval: true, fn: () => true });
  await assert.rejects(() => approval.call("review", {}), { code: "HUMAN_APPROVAL_REQUIRED" });
  const preview = await approval.call("review", {}, { preview: true });
  approval.approvePreview(preview.confirmToken);
  assert.ok((await approval.call("review", {}, { confirmToken: preview.confirmToken })).handle);
} finally {
  Date.now = realNow;
}

const handler = createSxpFetchHandler(new AgentKernel(), { signingSecret: "fixture", maxFrameBytes: 64 });
for (const encoding of ["identity", "deflate"]) {
  const payload = "example ".repeat(11);
  const req = new Request("http://localhost/", { method: "POST", headers: { "content-encoding": encoding },
    body: encoding === "deflate" ? deflateSync(payload) : payload,
  });
  const response = await handler(req);
  assert.equal(response.status, 413);
  assert.equal((await response.json()).error.code, "FRAME_TOO_LARGE");
}
console.log("Service lifecycle and bounded HTTP tests passed.");
