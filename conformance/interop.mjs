import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { once } from "node:events";
import { Readable } from "node:stream";
import { promisify } from "node:util";
import { AgentKernel, CORE_PROFILE, SxpHttpClient, contentHash, createSxpFetchHandler } from "@sxp/core";

const secret = "interop-fixture-key";
const kernel = new AgentKernel();
kernel.registerTool({ name: "echo", outputPolicy: { classification: "public" }, fn: (args) => args });

if (process.argv[2] === "client") {
  const url = process.argv[3];
  // Each client starts with an empty rails cache.
  for (const sequence of [1, 2]) {
    const body = {
      causal_parent: null, capability: kernel.capability, budget: {}, effect: "read",
      rails: kernel.rails, provenance: null, profile: { active: CORE_PROFILE, supported: [CORE_PROFILE] },
      payload: { target: "echo", args: { text: "跨 language", sequence } },
    };
    const envelope = { ...body, id: await contentHash(body) };
    const client = new SxpHttpClient(url, { signingSecret: secret });
    const { reply } = await client.sendAndReceive(envelope);
    assert.equal(reply.causal_parent, envelope.id);
    assert.deepEqual(reply.payload.data.fields, body.payload.args);
    const expected = await kernel.store.put(body.payload.args, { policy: { classification: "public" }, taint: "untrusted_data" });
    assert.equal(reply.payload.ref_id, expected.ref_id);
    await assert.rejects(() => client.sendAndReceive(envelope), /REPLAY_DETECTED/);
  }
} else {
  const handler = createSxpFetchHandler(kernel, { signingSecret: secret });
  const server = createServer(async (incoming, outgoing) => {
    const request = new Request("http://localhost/", {
      method: "POST", headers: incoming.headers, body: Readable.toWeb(incoming), duplex: "half",
    });
    const response = await handler(request);
    outgoing.writeHead(response.status, Object.fromEntries(response.headers));
    outgoing.end(await response.text());
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const url = "http://127.0.0.1:" + server.address().port;
    const run = await promisify(execFile)(process.argv[2] ?? "python", ["interop.py", url], { timeout: 60_000 });
    process.stdout.write(run.stdout);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}
