import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { AgentKernel } from "scoped-execution-protocol";
import {
  contractHashes,
  createGuardedKernel,
  createMcpGuardHandler,
  McpServer,
} from "scoped-execution-protocol/bridges";
import { mint, attenuate, verify } from "scoped-execution-protocol/grants";
import { loadSkill } from "scoped-execution-protocol/harness";
import { FileStateStore } from "scoped-execution-protocol/state";

function annotations(tools) {
  assert.ok(tools.length);
  for (const tool of tools) {
    assert.deepEqual(Object.keys(tool.annotations).sort(), [
      "destructiveHint",
      "idempotentHint",
      "openWorldHint",
      "readOnlyHint",
    ]);
    assert.ok(
      Object.values(tool.annotations).every((v) => typeof v === "boolean"),
    );
  }
}

const root = await mkdtemp(join(tmpdir(), "sxp-consumer-"));
try {
  const key = randomBytes(32),
    id = { grant_id: "g", mission_id: "m", aud: "provider" };
  const grant = await attenuate(await mint(key, id), {
    tools: ["source", "count"],
  });
  const k = new AgentKernel({
    stateStore: new FileStateStore(join(root, "state")),
    grantVerifier: (g) => verify(g, key, id),
  });
  const clearance = {
    ...k.capability.clearance,
    max_classification: "confidential",
  };
  k.capability = { ...k.capability, clearance };
  k.swapSubstrate("private", clearance);
  const s = new McpServer({ kernel: k }),
    inputSchema = { type: "object" };
  s.tool("lookup", { effect: "read", inputSchema }, ({ id }) => ({ id }));
  s.tool(
    "source",
    {
      effect: "read",
      inputSchema,
      policy: "confidential",
      redactFields: ["secret"],
    },
    () => ({ secret: "hidden" }),
  );
  s.tool(
    "count",
    { effect: "read", inputSchema, acceptsRef: true, sinkClearance: clearance },
    ({ value }) => value.secret.length,
  );
  const list = { id: 1, method: "tools/list" };
  const tools = (await s.dispatch(list, "local")).result.tools;
  annotations(tools);
  const proxy = createMcpGuardHandler(k, { bearerToken: "fixture" });
  const proxied = await proxy(
    new Request("http://localhost/mcp", {
      method: "POST",
      headers: {
        authorization: "Bearer fixture",
        "content-type": "application/json",
      },
      body: JSON.stringify(list),
    }),
  );
  annotations((await proxied.json()).result.tools);
  const invoke = async (name, args) =>
    (
      await s.dispatch(
        {
          id: 2,
          method: "tools/call",
          params: { name, arguments: args, grant },
        },
        "local",
      )
    ).result;
  const first = await invoke("source", {});
  assert.ok(!JSON.stringify(first).includes("hidden"));
  const second = await invoke("count", { value: first.content[0].text });
  assert.equal(
    k.store.inspect(second.structuredContent.ref, "raw", { clearance }).data,
    6,
  );
  const limited = await attenuate(grant, { max_spend_usd: 1 });
  assert.ok(
    (await k.stateStore.reserveGrantSpend("g", 1_000_000, 1_000_000))[0],
  );
  await assert.rejects(
    k.call("source", {}, { grant: limited, quotedCostUsd: 0.01 }),
    (e) => e.code === "HARD_RAIL:mission_grant",
  );
  const skill = join(root, "notes");
  await mkdir(skill);
  await writeFile(
    join(skill, "SKILL.md"),
    'Task\n```sxp-policy\n{"max_effect":"read"}\n```\n',
  );
  await writeFile(
    join(root, "AGENTS.md"),
    '```sxp-policy\n{"allowed_tools":["Read"]}\n```\n',
  );
  const reviewed = Object.fromEntries(
    await Promise.all(
      tools.map(async (t) => [
        t.name,
        {
          ...(await contractHashes(t)),
          effect: t.name === "lookup" ? "read" : "unverified_write",
        },
      ]),
    ),
  );
  const pins = {
    version: 1,
    servers: { notes: reviewed },
    skills: {
      notes: { hash_alg: "sha256", bundle_sha256: (await loadSkill(skill)).bundle_sha256 },
    },
  };
  await writeFile(join(root, "sxp.pins.json"), JSON.stringify(pins));
  const caller = await createGuardedKernel(
    { mcpServers: { notes: {} } },
    { pins, rpcFactory: () => (req) => s.dispatch(req, "local") },
  );
  assert.match(
    (await caller.call("notes.lookup", { id: "T-42" })).handle.short_id,
    /^REF#/,
  );
  const parent = await AgentKernel.fromWorkspace(root);
  parent.registerTool({ name: "Read", fn: () => "ok" });
  const child = await (await parent.activateSkill(skill)).fork();
  const branch = await child.branchFrom(await child.snapshot());
  assert.ok((await branch.call("Read", {})).handle);
  await writeFile(join(skill, "new"), "added");
  await assert.rejects(
    parent.activateSkill(skill),
    (e) => e.code === "SKILL_PIN_MISMATCH",
  );
  for (const [tool, expected] of [
    ["Read", "allow"],
    ["Edit", "deny"],
  ]) {
    const proc = spawnSync(
      process.execPath,
      [
        resolve("node_modules/scoped-execution-protocol/dist/cli.js"),
        "hook",
        "pre-tool",
        "--workspace",
        root,
      ],
      {
        encoding: "utf8",
        input: JSON.stringify({
          session_id: "installed",
          tool_name: tool,
          tool_input: { path: "notes" },
        }),
      },
    );
    assert.equal(proc.status, expected === "deny" ? 2 : 0, proc.stderr);
    assert.equal(JSON.parse(proc.stdout).decision, expected);
  }
  await proxy.close();
} finally {
  await rm(root, { recursive: true, force: true });
}
console.log("Installed Node milestone checks passed.");
