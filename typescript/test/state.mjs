import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AgentKernel } from "../dist/index.js";
import { handleInboundMcpJsonRpc } from "../dist/bridges/index.js";
import { MemoryStateStore, FileStateStore, verifyStateStoreContract } from "../dist/state.js";

const kernel = new AgentKernel();
for (const effect of ["read", "soft_hold", "best_effort_undo", "idempotent", "unverified_write", "irreversible"])
  kernel.registerTool({ name: effect, effect, fn: () => ({}) });
for (const progressiveFacade of [true, false]) {
  const { result } = await handleInboundMcpJsonRpc(kernel, { method: "tools/list", id: 1 }, { progressiveFacade });
  assert.ok(result.tools.length);
  for (const { annotations } of result.tools) {
    assert.deepEqual(Object.keys(annotations).sort(), ["destructiveHint", "idempotentHint", "openWorldHint", "readOnlyHint"]);
    assert.ok(Object.values(annotations).every(v => typeof v === "boolean"));
  }
}
await verifyStateStoreContract(new MemoryStateStore(2), { replayCapacity: 2 });
const dir = await mkdtemp(join(tmpdir(), "sxp-state-"));
try {
  const reopen = () => new FileStateStore(dir, { maxEntries: 2 });
  await verifyStateStoreContract(reopen(), { reopen, replayCapacity: 2 });
  const module = new URL("../dist/state.js", import.meta.url).href;
  const code = `import { FileStateStore } from ${JSON.stringify(module)};
    const s = new FileStateStore(process.argv[1]); let wins = 0;
    for (let i = 0; i < 20; i++) if ((await s.reserveGrantSpend("shared", 1, 50))[0]) wins++;
    console.log(wins);`;
  const run = promisify(execFile);
  const results = await Promise.all(Array.from({length: 6}, () => run(process.execPath, ["--input-type=module", "-e", code, dir])));
  assert.equal(results.reduce((n, r) => n + Number(r.stdout), 0), 50);
  assert.equal(await reopen().get("grant-spend:shared"), 50);
  const { stdout } = await run(process.execPath, ["-e", "console.log(process.pid)"]);
  await writeFile(join(dir, "lock." + stdout.trim() + ".dead.1"), "");
  assert.equal(await reopen().get("grant-spend:shared"), 50);
} finally {
  await rm(dir, { recursive: true, force: true });
}
