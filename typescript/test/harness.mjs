import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { once } from "node:events";
import {
  readFile,
  writeFile,
  mkdir,
  mkdtemp,
  symlink,
  rm,
} from "node:fs/promises";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { AgentKernel, contentHash } from "../dist/index.js";
import { classifyShell, confinedPath, loadSkill } from "../dist/harness.js";

const vectors = JSON.parse(
  await readFile(new URL("../../conformance/vectors.json", import.meta.url)),
);
for (const v of vectors.context_digests)
  assert.equal(await contentHash(v.payload), "sha256:" + v.sha256);
const root = await mkdtemp(join(tmpdir(), "sxp-harness-"));
try {
  const k = new AgentKernel({ maxStoreItems: 3 });
  k.capability = { ...k.capability, max_effect: "irreversible" };
  k.registerTool({ name: "read", fn: (a) => a });
  k.registerTool({ name: "pay", effect: "irreversible", fn: (a) => a });
  k.registerTool({ name: "unsafe", untrusted: true, fn: (a) => a });
  const pin = (await k.call("read", {})).handle;
  k.pinRef(pin.short_id);
  for (let i = 0; i < 10; i++) await k.call("read", { i });
  assert.ok(k.store.getHandle(pin.ref_id));
  const children = await Promise.all(
    Array.from({ length: 5 }, () =>
      k.fork({ grantCaveat: { max_spend_usd: 3 } }),
    ),
  );
  const results = await Promise.allSettled(
    children.map((c) => c.call("read", { amount: 1 })),
  );
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 3);
  const child = await k.fork({ grantCaveat: { max_spend_usd: 5 } });
  child.pinRef((await child.call("read", {})).handle.short_id);
  const checkpoint = await child.snapshot(),
    args = { amount: 2 };
  const lease = await child.call("pay", args, { preview: true });
  child.approvePreview(lease.confirmToken);
  await child.call("pay", args, { confirmToken: lease.confirmToken });
  const branch = await child.branchFrom(checkpoint);
  assert.equal((await branch.compactionManifest()).remaining_usd, 0);
  assert.equal((await branch.compactionManifest()).refs.length, 1);
  await assert.rejects(
    branch.call("pay", args, { confirmToken: lease.confirmToken }),
  );
  await assert.rejects(branch.call("read", { amount: 1 }));
  const h = (await child.call("unsafe", { content: "private" })).handle;
  assert.equal(k.store.getHandle(h.ref_id), undefined);
  await k.join(child, { importRefs: [h.ref_id] });
  assert.equal((await k.compactionManifest()).taint, "untrusted_data");
  await mkdir(join(root, "src"));
  await symlink(dirname(root), join(root, "out"), "junction");
  for (const p of [
    "out/escape",
    "../escape",
    ".git/config",
    "src/id_rsa",
    "src/key.pem",
    "src/.env.local",
  ])
    await assert.rejects(confinedPath(root, p));
  for (const cmd of [
    "rg --pre helper abc",
    "git -c core.x=y status",
    "find . -exec cat data",
    "git diff --ext-diff",
  ])
    assert.notEqual(await classifyShell(cmd, root), "read");
  assert.equal(await classifyShell("cat 'src/a b'", root), "read");
  const bundle = join(root, "notes");
  const v = vectors.skill_bundles[0];
  for (const [name, data] of Object.entries(v.contents)) {
    await mkdir(dirname(join(bundle, name)), { recursive: true });
    await writeFile(join(bundle, name), data);
  }
  const skill = await loadSkill(bundle);
  assert.deepEqual(skill.files, v.files);
  assert.equal(skill.bundle_sha256, v.bundle_sha256);
  assert.equal(skill.hash_alg, vectors.crypto_agility.pin_hash_alg);
  const skillPin = {hash_alg:skill.hash_alg, bundle_sha256:skill.bundle_sha256};
  const pins = {version:1, servers:{}, skills:{notes:skillPin}};
  const location = join(root, "sxp.pins.json");
  await writeFile(location, JSON.stringify(pins));
  await writeFile(
    join(root, "AGENTS.md"),
    'rules\n```sxp-policy\n{"allowed_tools":["read","Read","Edit"],"max_spend_usd":1,"redact_fields":["secret"]}\n```\n',
  );
  const workspace = await AgentKernel.fromWorkspace(root);
  workspace.registerTool({ name: "read", fn: (a) => a });
  workspace.registerTool({ name: "other", fn: (a) => a });
  for (const alg of vectors.crypto_agility.reject_pin_hash_algs) {
    if (alg === null) delete skillPin.hash_alg;
    else skillPin.hash_alg = alg;
    await writeFile(location, JSON.stringify(pins));
    await assert.rejects(workspace.activateSkill(bundle), {code:"SKILL_PIN_MISMATCH"});
  }
  skillPin.hash_alg = skill.hash_alg;
  await writeFile(location, JSON.stringify(pins));
  await assert.rejects(workspace.activateSkill(bundle, {allowedAlgs:[]}), {code:"SKILL_PIN_MISMATCH"});
  const scoped = await workspace.activateSkill(bundle);
  await scoped.call("read", {});
  await assert.rejects(scoped.call("other", {}));
  await writeFile(join(bundle, "injected"), "extra");
  await assert.rejects(workspace.activateSkill(bundle), {
    code: "SKILL_PIN_MISMATCH",
  });
  async function hook(stage, payload, fmt = "generic") {
    const p = spawn(
      process.execPath,
      ["dist/cli.js", "hook", stage, "--workspace", root, "--format", fmt],
      { stdio: ["pipe", "pipe", "inherit"] },
    );
    let output = "";
    p.stdout.on("data", (s) => (output += s));
    const done = once(p, "close");
    p.stdin.end(JSON.stringify(payload));
    return [(await done)[0], JSON.parse(output)];
  }
  const event = {
    session_id: "x",
    tool_name: "Read",
    tool_input: { file_path: "file" },
    quoted_cost_usd: 1,
  };
  assert.equal((await hook("pre-tool", event))[1].decision, "allow");
  assert.equal((await hook("pre-tool", event))[0], 2);
  const post = (
    await hook("post-tool", {
      ...event,
      tool_response: { secret: "sensitive" },
    })
  )[1];
  assert.ok(post.tainted);
  assert.ok(!JSON.stringify(post).includes("sensitive"));
  assert.equal(
    (
      await hook(
        "pre-tool",
        { ...event, tool_name: "Edit", quoted_cost_usd: 0 },
        "claude-code",
      )
    )[1].hookSpecificOutput.permissionDecision,
    "deny",
  );
} finally {
  await rm(root, { recursive: true, force: true });
}
