// Fail-closed boundaries: replay capacity, held spend, audit checkpoints and catalog taint.
// Each assertion has a guard behind it that, if removed, makes this file fail. It mirrors python/tests/test_security_boundaries.py.
import assert from "node:assert/strict";
import {
  AgentKernel, AppConnector, CredentialVault, DEFAULT_MAX_NONCES, MemoryStateStore, NotCommittedError, OutcomeUncertainError,
  ReplayGuard, SXPError, SxpHttpClient, contentHash, createSxpFetchHandler,
} from "../dist/index.js";
import { wrapMcpServer, connectMcpConfig } from "../dist/bridges/index.js";

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const capability = (max_effect, over = {}) => ({
  token_id: "cap", issuer: "local", subject: "agent-7", taint: "instruction", allowed_actions: ["*"], allowed_scopes: ["*"],
  max_effect, expires_at_ms: null, credential_ref: null, credential_scopes: [], signature: null, ...over,
});
const spendRail = (max) => ({ id: "spend", kind: "max_numeric_arg", description: "cap", params: { field: "amount", max } });
const isCode = (code) => (e) => e instanceof SXPError && e.code === code;

// 1. A full replay window refuses instead of evicting, for every backing that has a capacity.
{
  const guards = () => ({
    "in-memory guard": new ReplayGuard({ maxEntries: 2, ttlMs: 1_000 }),
    "memory state store": new ReplayGuard({ ttlMs: 1_000, store: new MemoryStateStore(2) }),
  });
  for (const [name, guard] of Object.entries(guards())) {
    guard.checkAndRecord("a", 0);
    guard.checkAndRecord("b", 0);
    assert.throws(() => guard.checkAndRecord("c", 500), isCode("REPLAY_CAPACITY_EXCEEDED"), `${name}: both ids are live, nothing to prune`);
    assert.throws(() => guard.checkAndRecord("a", 500), isCode("REPLAY_DETECTED"), `${name}: nothing was evicted, so a captured envelope is still a replay`);
    assert.throws(() => guard.checkAndRecord("c", 501), isCode("REPLAY_CAPACITY_EXCEEDED"), `${name}: a refused id was not recorded`);
    guard.checkAndRecord("c", 1_500); // a and b expired, so pruning made room honestly
    guard.checkAndRecord("a", 1_501); // a is outside its window now; the freshness check covers that case
    assert.throws(() => guard.checkAndRecord("d", 1_502), isCode("REPLAY_CAPACITY_EXCEEDED"), `${name}: c and a are live, so it is full again`);
  }
  for (const [name, guard] of Object.entries({ ...guards(), single: new ReplayGuard({ maxEntries: 1 }) })) {
    const tiny = name === "single" ? guard : new ReplayGuard({ ttlMs: 1_000, store: new MemoryStateStore(1) });
    tiny.checkAndRecord("only", 0);
    assert.throws(() => tiny.checkAndRecord("only", 1), isCode("REPLAY_DETECTED"), `${name}: a duplicate is a replay even when the window is full`);
  }
  for (const invalid of [0, -1, 1.5, Number.NaN]) {
    assert.throws(() => new ReplayGuard({ maxEntries: invalid }), RangeError);
    assert.throws(() => new MemoryStateStore(invalid), RangeError);
  }
  // 300 s of live ids at the default capacity is ~218 requests per second per process.
  assert.ok(DEFAULT_MAX_NONCES / 300 >= 200);
  assert.equal(new ReplayGuard().maxEntries, DEFAULT_MAX_NONCES);
}

// 2. Over HTTP a full window is a retryable 503, a captured envelope still cannot replay, and an unsigned flood cannot fill it.
{
  const secret = "boundaries-secret";
  const caller = { max_classification: "public", allowed_residencies: ["*"], allowed_purposes: ["*"] };
  const serve = (guard) => {
    const kernel = new AgentKernel({ rails: [] });
    kernel.registerTool({ name: "echo", effect: "read", outputPolicy: { classification: "public" }, fn: (args) => args });
    const handler = createSxpFetchHandler(kernel, { signingSecret: secret, callerClearance: caller, replayGuard: guard });
    const client = (key) => new SxpHttpClient("https://agent.local/sxp", { signingSecret: key, fetchFn: async (url, init) => handler(new Request(url, init)) });
    const envelope = async (text) => {
      const body = {
        causal_parent: null, capability: kernel.capability, budget: kernel.budget.limit, effect: "read", rails: [], provenance: null,
        profile: { active: "sxp:core/0.1", supported: ["sxp:core/0.1"] }, payload: { target: "echo", args: { text } },
      };
      return { ...body, id: await contentHash(body) };
    };
    return { client, envelope };
  };

  const guard = new ReplayGuard({ maxEntries: 1, ttlMs: 300_000 });
  const { client, envelope } = serve(guard);
  const first = await envelope("one");
  assert.equal((await client(secret).sendAndReceive(first)).reply.payload.data.fields.text, "one");
  await assert.rejects(async () => client(secret).sendAndReceive(await envelope("two")), /SXP HTTP error 503.*REPLAY_CAPACITY_EXCEEDED/s);
  await assert.rejects(() => client(secret).sendAndReceive(first), /SXP HTTP error 400.*REPLAY_DETECTED/s);
  assert.equal(guard.seen.size, 1, "the refused request was never recorded");

  const flooded = new ReplayGuard({ maxEntries: 1, ttlMs: 300_000 });
  const target = serve(flooded);
  for (let n = 0; n < 5; n++) {
    await assert.rejects(async () => target.client("not-the-servers-key").sendAndReceive(await target.envelope(`forged-${n}`)), /SXP HTTP error 400/);
  }
  assert.equal(flooded.seen.size, 0, "nothing is recorded before the signature is verified");
  await target.client(secret).sendAndReceive(await target.envelope("real")); // the real caller is unaffected
}

// 3. Held spend on a call: only a proven non-commit refunds, everything else stays counted until the host reconciles.
{
  const build = (fn, over = {}, opts = {}) => {
    const kernel = new AgentKernel({ capability: capability("idempotent", over), rails: [spendRail(100)], ...opts });
    kernel.registerTool({ name: "pay", effect: "idempotent", fn, ...(opts.tool ?? {}) });
    return kernel;
  };
  const outcomes = (...steps) => { const queue = [...steps]; return () => { const next = queue.shift() ?? { ok: true }; if (next instanceof Error) throw next; return next; }; };

  // An unproven failure holds the amount, blocks the over-cap retry, and is released only by the host.
  {
    const kernel = build(outcomes(Object.assign(new Error("gateway timed out"), { code: "ETIMEDOUT" }), { ok: true }, { ok: true }));
    let receipt;
    await assert.rejects(() => kernel.call("pay", { amount: 80 }), (e) => {
      receipt = e.receipt;
      return e instanceof OutcomeUncertainError && e.code === "OUTCOME_UNCERTAIN" && typeof e.receipt === "string";
    });
    await assert.rejects(() => kernel.call("pay", { amount: 80 }), isCode("HARD_RAIL:spend")); // the held 80 still counts
    const [held] = kernel.uncertainSpend();
    assert.deepEqual([held.receipt, held.held], [receipt, { spend: 80 }]);
    assert.equal((await kernel.reconcileSpend(receipt, { committed: false })).outcome, "released");
    await kernel.call("pay", { amount: 80 });
    await assert.rejects(() => kernel.reconcileSpend(receipt, { committed: false }), isCode("UNKNOWN_RECEIPT")); // resolves once
    assert.deepEqual(kernel.uncertainSpend(), []);
  }
  // A confirmed commit keeps the amount counted for good.
  {
    const kernel = build(outcomes(new Error("socket closed after sending")));
    let receipt;
    await assert.rejects(() => kernel.call("pay", { amount: 80 }), (e) => { receipt = e.receipt; return e instanceof OutcomeUncertainError; });
    assert.equal((await kernel.reconcileSpend(receipt, { committed: true })).outcome, "committed");
    await assert.rejects(() => kernel.call("pay", { amount: 80 }), isCode("HARD_RAIL:spend"));
    assert.deepEqual(kernel.uncertainSpend(), []);
  }
  // Two racing resolutions: exactly one wins.
  {
    const kernel = build(outcomes(new Error("boom")));
    let receipt;
    await assert.rejects(() => kernel.call("pay", { amount: 80 }), (e) => { receipt = e.receipt; return true; });
    const settled = await Promise.allSettled([kernel.reconcileSpend(receipt, { committed: false }), kernel.reconcileSpend(receipt, { committed: false })]);
    assert.deepEqual(settled.map((r) => r.status).sort(), ["fulfilled", "rejected"]);
    await kernel.call("pay", { amount: 80 }); // released exactly once, not twice
    await assert.rejects(() => kernel.call("pay", { amount: 30 }), isCode("HARD_RAIL:spend"));
  }
  // A typed non-commit refunds and leaves nothing held.
  {
    const kernel = build(outcomes(new NotCommittedError("refused before executing"), { ok: true }, { ok: true }));
    await assert.rejects(() => kernel.call("pay", { amount: 80 }), (e) => e instanceof NotCommittedError);
    await kernel.call("pay", { amount: 80 });
    await assert.rejects(() => kernel.call("pay", { amount: 80 }), isCode("HARD_RAIL:spend"));
    assert.deepEqual(kernel.uncertainSpend(), []);
  }
  // No money at stake: reported as it always was.
  {
    const kernel = new AgentKernel({ capability: capability("read"), rails: [spendRail(100)] });
    kernel.registerTool({ name: "lookup", fn: () => { throw new RangeError("upstream down"); } });
    await assert.rejects(() => kernel.call("lookup", {}), RangeError);
    assert.deepEqual(kernel.uncertainSpend(), []);
  }
  // Unreconciled outcomes are bounded, so forgotten receipts cannot pile up forever (4096 is the kernel's limit).
  {
    const kernel = new AgentKernel({ capability: capability("idempotent"), rails: [spendRail(1_000_000)] });
    let dispatched = 0;
    kernel.registerTool({ name: "pay", effect: "idempotent", fn: () => { dispatched++; throw new Error("timed out"); } });
    for (let n = 0; n < 4096; n++) await assert.rejects(() => kernel.call("pay", { amount: 1 }), (e) => e instanceof OutcomeUncertainError);
    await assert.rejects(() => kernel.call("pay", { amount: 1 }), isCode("UNCERTAIN_CAPACITY"));
    assert.equal(dispatched, 4096, "refused before it was dispatched");
    await kernel.reconcileSpend(kernel.uncertainSpend()[0].receipt, { committed: false });
    await assert.rejects(() => kernel.call("pay", { amount: 1 }), (e) => e instanceof OutcomeUncertainError); // room again
  }

  // With a credential in play the new error carries nothing from the tool, the audit log or the receipt.
  {
    const secret = "s3cr3t-token-value";
    const kernel = new AgentKernel({
      capability: capability("idempotent", { credential_ref: "cred", credential_scopes: ["write"] }), rails: [spendRail(100)],
      vault: new CredentialVault({ tokenProvider: () => ({ bearer: secret }) }),
    });
    kernel.registerTool({ name: "svc.pay", effect: "idempotent", appId: "svc", requiredScopes: ["write"], fn: () => { throw new Error(`upstream rejected ${secret}`); } });
    await assert.rejects(() => kernel.call("svc.pay", { amount: 80 }), (e) => {
      assert.ok(e instanceof OutcomeUncertainError);
      assert.ok(!`${e.message} ${e.recoveryHint} ${JSON.stringify(e)}`.includes(secret));
      assert.equal(e.cause, undefined, "the tool's own error is not chained when a credential was in play");
      return true;
    });
    assert.ok(!JSON.stringify(kernel.exportAuditLog()).includes(secret));
    assert.ok(!JSON.stringify(kernel.uncertainSpend()).includes(secret));
    assert.equal(kernel.uncertainSpend().length, 1);
  }
}

// 4. A background call that fails without proof also holds its spend; a typed non-commit refunds it.
{
  const until = async (condition, timeoutMs = 5000) => {
    const start = Date.now();
    while (!condition()) {
      if (Date.now() - start > timeoutMs) throw new Error("timed out waiting for a background call");
      await sleep(2);
    }
  };
  for (const [label, failure, refunds] of [
    ["unproven", () => new Error("upstream timed out"), false],
    ["proven non-commit", () => new NotCommittedError("refused before executing"), true],
  ]) {
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const kernel = new AgentKernel({ capability: capability("idempotent"), rails: [spendRail(10)] });
    kernel.registerTool({ name: "paid.report", effect: "idempotent", longRunning: true, fn: async () => { await gate; throw failure(); } });
    const first = (await kernel.call("paid.report", { amount: 6 })).handle.short_id;
    release();
    await until(() => kernel.pending.get(first).outcome !== null);
    const status = await kernel.inspect(first);
    assert.equal(status.status, "failed", label);
    if (refunds) {
      assert.deepEqual(kernel.uncertainSpend(), [], label);
      assert.ok((await kernel.call("paid.report", { amount: 6 })).handle.short_id, "refunded: room again");
    } else {
      assert.equal(status.error_code, "OUTCOME_UNCERTAIN", label);
      await assert.rejects(() => kernel.call("paid.report", { amount: 6 }), isCode("HARD_RAIL:spend")); // still counted
      const [held] = kernel.uncertainSpend();
      assert.deepEqual(held.held, { spend: 6 });
      await kernel.reconcileSpend(held.receipt, { committed: false });
      assert.ok((await kernel.call("paid.report", { amount: 6 })).handle.short_id);
    }
  }
}

// 5. Audit checkpoints: the hook ships a pair that matches the log, and anchoring catches a rewritten or truncated log.
{
  const forge = async (entries, index) => {
    const forged = entries.map((entry) => ({ ...entry }));
    forged[index].status = "forged";
    for (let i = index; i < forged.length; i++) {
      if (i > index) forged[i].prev_hash = forged[i - 1].entry_hash;
      const { entry_hash: _ignored, ...body } = forged[i];
      forged[i].entry_hash = await contentHash(body);
    }
    return forged;
  };
  const build = (opts = {}) => {
    const kernel = new AgentKernel({ capability: capability("read"), rails: [], ...opts });
    kernel.registerTool({ name: "ping", fn: () => ({ ok: true }) });
    return kernel;
  };
  const shipped = [];
  const kernel = build({ onCheckpoint: (root, seq) => { shipped.push([root, seq]); }, checkpointEvery: 3 });
  for (let n = 0; n < 6; n++) await kernel.call("ping", { n });
  const log = kernel.exportAuditLog();
  assert.ok(shipped.length >= 2);
  assert.ok(shipped.every(([, seq]) => seq % 3 === 0));
  const bySeq = new Map(log.map((entry) => [entry.seq, entry.entry_hash]));
  for (const [root, seq] of shipped) assert.equal(root, bySeq.get(seq), "the root hash is the chain head at that sequence number");
  assert.equal(await AgentKernel.verifyAuditChain(log, shipped), true);

  const forged = await forge(log, 0);
  assert.equal(await AgentKernel.verifyAuditChain(forged), true, "a chain alone proves consistency, not authenticity");
  assert.equal(await AgentKernel.verifyAuditChain(forged, shipped), false, "but the shipped pair no longer appears in it");

  const lastSeq = Math.max(...shipped.map(([, seq]) => seq));
  const cut = log.filter((entry) => entry.seq < lastSeq);
  assert.equal(await AgentKernel.verifyAuditChain(cut), true);
  assert.equal(await AgentKernel.verifyAuditChain(cut, shipped), false, "a truncated tail fails the anchored check");
  assert.equal(await AgentKernel.verifyAuditChain([], shipped), false);

  const head = [log.at(-1).entry_hash, log.at(-1).seq];
  for (const bad of [[["sha256:wrong", head[1]]], [[head[0], head[1] + 1]], [["only-one"]], [[1, 2]], [[head[0], "7"]]]) {
    assert.equal(await AgentKernel.verifyAuditChain(log, bad), false, JSON.stringify(bad));
  }

  // Without a hook nothing changes, and a forced checkpoint returns the head.
  const plain = build();
  assert.equal(await plain.checkpoint(), null);
  for (let n = 0; n < 4; n++) await plain.call("ping", { n });
  const plainLog = plain.exportAuditLog();
  assert.equal(await AgentKernel.verifyAuditChain(plainLog), true);
  assert.deepEqual(await plain.checkpoint(), [plainLog.at(-1).entry_hash, plainLog.at(-1).seq]);
  assert.equal(plain.auditCheckpointFailures, 0);

  // A failing sink (sync throw or async rejection) never breaks a call, is counted, and a forced checkpoint rejects.
  for (const sink of [() => { throw new Error("store down"); }, async () => { throw new Error("store down"); }]) {
    const failing = build({ onCheckpoint: sink, checkpointEvery: 1 });
    assert.ok((await failing.call("ping", {})).handle);
    await sleep(5);
    assert.ok(failing.auditCheckpointFailures >= 1);
    assert.equal(await AgentKernel.verifyAuditChain(failing.exportAuditLog()), true);
    await assert.rejects(() => failing.checkpoint(), /store down/);
  }
  for (const invalid of [0, -1, 1.5, "100"]) assert.throws(() => new AgentKernel({ onCheckpoint: () => {}, checkpointEvery: invalid }), RangeError);
}

// 5b. An anchor older than the log fails by default, so deleting the head of an exported log cannot hide behind anchors that predate it.
// A ring buffer that rolled over legitimately looks identical, so accepting it is an explicit operator decision, and it is reported as such.
{
  const rehash = async (entries, from) => {
    const out = entries.map((entry) => ({ ...entry }));
    for (let i = from; i < out.length; i++) {
      if (i > 0) out[i].prev_hash = out[i - 1].entry_hash;
      const { entry_hash: _ignored, ...body } = out[i];
      out[i].entry_hash = await contentHash(body);
    }
    return out;
  };
  const forgeAt = async (entries, index) => {
    const out = entries.map((entry) => ({ ...entry }));
    out[index].status = "forged";
    return rehash(out, index);
  };
  const anchored = async ({ calls = 8, every = 2, ...options } = {}) => {
    const shipped = [];
    const kernel = new AgentKernel({ capability: capability("read"), rails: [], onCheckpoint: (root, seq) => { shipped.push([root, seq]); }, checkpointEvery: every, ...options });
    kernel.registerTool({ name: "ping", fn: () => ({ ok: true }) });
    for (let n = 0; n < calls; n++) await kernel.call("ping", { n });
    return { log: kernel.exportAuditLog(), shipped };
  };
  const report = (entries, anchors, opts) => AgentKernel.verifyAuditChainReport(entries, anchors, opts);

  // Head deletion: what is left is still a consistent chain, and the anchors for what was deleted are what the attacker wants unchecked.
  {
    const { log, shipped } = await anchored();
    const cut = log.slice(Math.floor(log.length / 2));
    const older = shipped.filter(([, seq]) => seq < cut[0].seq).map(([, seq]) => seq).sort((a, b) => a - b);
    assert.ok(older.length > 0, "the deleted entries were anchored");
    assert.equal(await AgentKernel.verifyAuditChain(cut), true, "consistency alone cannot see the cut");
    assert.equal(await AgentKernel.verifyAuditChain(cut, shipped), false, "it used to pass: an anchor older than the log was skipped");
    const r = await report(cut, shipped);
    assert.deepEqual([r.ok, r.reason], [false, "anchor_before_window"]);
    assert.deepEqual(r.anchors_unverifiable, older);
    assert.equal(r.head_dropped, true);
    assert.ok(r.anchors_checked > 0, "the anchors inside the log were still checked");
    assert.match(r.message, /allowTruncated/);
  }

  // A rollover is accepted only when asked for, and the result says what could not be checked.
  {
    const { log, shipped } = await anchored({ calls: 10, every: 2, maxAuditEntries: 6 });
    assert.ok(log[0].seq > 1, "the head really rolled off");
    const older = shipped.filter(([, seq]) => seq < log[0].seq).map(([, seq]) => seq).sort((a, b) => a - b);
    assert.ok(older.length > 0);
    assert.equal(await AgentKernel.verifyAuditChain(log), true, "unanchored verification is unchanged");
    assert.equal(await AgentKernel.verifyAuditChain(log, shipped), false);
    assert.equal(await AgentKernel.verifyAuditChain(log, shipped, { allowTruncated: true }), true);
    const r = await report(log, shipped, { allowTruncated: true });
    assert.deepEqual([r.ok, r.reason], [true, "ok_truncated"]);
    assert.deepEqual(r.anchors_unverifiable, older);
    assert.equal(r.anchors_checked, shipped.length - older.length);
    assert.equal(r.head_dropped, true);

    // allowTruncated never weakens a check inside the window.
    const forged = await forgeAt(log, 0);
    assert.equal(await AgentKernel.verifyAuditChain(forged, shipped, { allowTruncated: true }), false);
    assert.equal((await report(forged, shipped, { allowTruncated: true })).reason, "anchor_mismatch");
    const last = Math.max(...shipped.map(([, seq]) => seq));
    const cutTail = log.filter((entry) => entry.seq < last);
    const t = await report(cutTail, shipped, { allowTruncated: true });
    assert.deepEqual([t.ok, t.reason], [false, "tail_truncated"], "a cut tail is never a rollover");

    // When every anchor predates the log, the report says nothing authenticated it.
    const oldOnly = shipped.filter(([, seq]) => seq < log[0].seq);
    const none = await report(log, oldOnly, { allowTruncated: true });
    assert.deepEqual([none.ok, none.reason, none.anchors_checked], [true, "ok_truncated", 0]);
    assert.match(none.message, /No anchor authenticated this log/);
  }

  // Every failure has its own reason, and the boolean always agrees with the report.
  {
    const { log, shipped } = await anchored({ calls: 6, every: 1 });
    const head = shipped.at(-1);
    const dropped = log.filter((_, i) => i !== 2);
    const droppedAndRelinked = await rehash(dropped, 2);
    const edited = log.map((entry) => ({ ...entry })); edited[2].status = "edited";
    const noHash = log.map((entry) => ({ ...entry })); delete noHash[1].entry_hash;
    const badGenesis = log.map((entry) => ({ ...entry })); badGenesis[0].prev_hash = "sha256:not-genesis";
    const { entry_hash: _drop, ...genesisBody } = badGenesis[0];
    badGenesis[0].entry_hash = await contentHash(genesisBody);
    const cases = {
      ok: [log, shipped],
      anchor_mismatch: [await forgeAt(log, 1), shipped],
      tail_truncated: [log.filter((entry) => entry.seq < head[1]), shipped],
      entry_missing: [droppedAndRelinked, shipped],
      hash_mismatch: [edited, undefined],
      chain_broken: [dropped, undefined],
      malformed_entry: [noHash, undefined],
      genesis_mismatch: [badGenesis, undefined],
      malformed_anchor: [log, [["only-one"]]],
    };
    for (const [reason, [entries, anchors]] of Object.entries(cases)) {
      const r = await report(entries, anchors);
      assert.equal(r.reason, reason, `${reason}: ${r.message}`);
      assert.equal(r.ok, reason === "ok", reason);
      assert.equal(await AgentKernel.verifyAuditChain(entries, anchors), r.ok, `${reason}: the boolean agrees with the report`);
    }
    assert.equal((await report([], shipped)).reason, "tail_truncated");
    assert.equal((await report([])).reason, "ok");
  }
}

// 6. A catalog read is untainted by default and taints the branch only when the connector opts in.
{
  const build = async (flag) => {
    const kernel = new AgentKernel({ capability: capability("idempotent"), rails: [] });
    kernel.registerTool({ name: "send", effect: "idempotent", fn: () => ({ sent: true }) });
    const handle = await kernel.connectApp(new AppConnector("docs", { summary: "Docs", taintOnCatalogRead: flag }));
    return { kernel, handle };
  };
  const open = await build(undefined);
  assert.equal(open.handle.taint, "trusted_data");
  await open.kernel.inspect(open.handle.short_id);
  assert.equal(open.kernel.dag.branchTaint.get("main"), false);
  assert.ok((await open.kernel.call("send", {})).handle);

  const strict = await build(true);
  assert.equal(strict.handle.taint, "untrusted_data");
  assert.equal(strict.kernel.dag.branchTaint.get("main"), false, "connecting is not reading");
  await strict.kernel.inspect(strict.handle.short_id);
  assert.equal(strict.kernel.dag.branchTaint.get("main"), true);
  await assert.rejects(() => strict.kernel.call("send", {}), isCode("CAPABILITY_ESCALATION"));

  // The MCP bridge exposes the same switch and defaults it off.
  const rpcFn = () => ({ result: { tools: [], resources: [] } });
  assert.equal((await wrapMcpServer("srv", { serverOrigin: "srv.mcp", rpcFn })).taintOnCatalogRead, false);
  assert.equal((await wrapMcpServer("srv", { serverOrigin: "srv.mcp", rpcFn, taintOnCatalogRead: true })).taintOnCatalogRead, true);
  for (const flag of [false, true]) {
    const kernel = new AgentKernel();
    await connectMcpConfig(kernel, { mcpServers: { a: { url: "http://a.invalid/mcp" }, b: { url: "http://b.invalid/mcp" } } }, { rpcFactory: () => rpcFn, taintOnCatalogRead: flag });
    assert.deepEqual([...kernel.apps.values()].map((app) => app.taintOnCatalogRead), [flag, flag]);
  }
}

console.log("Boundary tests passed: replay capacity, held spend, audit checkpoints, audit anchors, catalog taint.");
