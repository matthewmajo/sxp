import assert from "node:assert/strict";
import {
  AgentKernel,
  AppConnector,
  CredentialVault,
  ElicitationNeeded,
  HandleStore,
  Reducer,
  SXPError,
} from "../dist/index.js";
import {
  buildAgUiEvent,
  exportToolsOpenAI,
  generateA2AAgentCard,
  handleInboundMcpJsonRpc,
} from "../dist/bridges/index.js";

// 1. AgentKernel modes: standard, compact, flat + spawnSystem2Escalation
{
  const kStd = new AgentKernel({
    mode: "standard",
    rails: [{ id: "prev", kind: "require_preview", description: "Require preview for writes", params: {} }],
  });
  kStd.registerTool({
    name: "notes.search",
    description: "Search notes",
    effect: "read",
    fn: ({ query }) => ({ query, hits: ["n1"] }),
  });
  const stdPrefix = kStd.projectImmutablePrefix();
  assert.ok(stdPrefix.includes("[EXECUTION MODEL]"), "standard mode includes orientation header");
  assert.ok(stdPrefix.includes("[HARD RAILS]"), "standard mode includes [HARD RAILS]");
  assert.deepEqual(
    kStd.exportActiveTools().map((t) => t.name),
    ["inspect", "call", "branch"],
    "standard mode exposes 3 meta-tools"
  );

  const kCompact = new AgentKernel({
    mode: "compact",
    rails: [{ id: "prev", kind: "require_preview", description: "Require preview", params: {} }],
  });
  kCompact.registerTool({
    name: "notes.search",
    description: "Search notes",
    effect: "read",
    fn: ({ query }) => ({ query }),
  });
  const compactPrefix = kCompact.projectImmutablePrefix();
  assert.ok(!compactPrefix.includes("[EXECUTION MODEL]"), "compact mode omits orientation header");
  assert.ok(compactPrefix.includes("[RAILS]"), "compact mode uses terse [RAILS] tag");
  assert.deepEqual(
    kCompact.exportActiveTools().map((t) => t.name),
    ["inspect", "call", "branch"],
    "compact mode exposes 3 meta-tools"
  );

  let holdCancelled = false;
  const kFlat = new AgentKernel({
    mode: "flat",
    rails: [{ id: "prev", kind: "require_preview", description: "Require preview", params: {} }],
  });
  kFlat.registerTool({
    name: "calendar.hold_slot",
    description: "Place a temporary hold on a calendar slot",
    effect: "soft_hold",
    inputSchema: { type: "object", properties: { slot: { type: "string" } }, required: ["slot"] },
    undoFactory: () => () => {
      holdCancelled = true;
    },
    fn: ({ slot }) => ({ held: slot, status: "soft_hold" }),
  });
  kFlat.registerTool({
    name: "logs.dump",
    description: "Dump a large log payload",
    effect: "read",
    fn: () => ({ entries: Array.from({ length: 40 }, (_, i) => `log-entry-${i}-payload`) }),
  });

  const flatTools = kFlat.exportActiveTools({ query: "calendar hold" });
  assert.ok(flatTools.some((t) => t.name === "calendar__hold_slot"), "flat mode exposes flattened tool");
  assert.equal(flatTools.at(-1).name, "inspect", "flat mode includes inspect fallback");

  // Atomic bounded SOFT_HOLD auto-commit + inline <= 512B + LIFO rollback
  const holdRes = await kFlat.dispatchToolCall("calendar__hold_slot", { slot: "10:00" });
  assert.equal(holdRes.preview, false);
  assert.ok(holdRes.compensateHandle, "auto-committed soft_hold registers compensation");
  const smallTurn = kFlat.projectTurn();
  assert.ok(smallTurn.includes('"held":"10:00"'), "flat mode auto-inlines <= 512B handle");
  assert.deepEqual(kFlat.rollbackAllLifo(), [holdRes.compensateHandle]);
  assert.equal(holdCancelled, true, "rollbackAllLifo runs undoFactory");

  // Large handle (>512B) + zero-copy System 2 escalation
  const largeRes = await kFlat.call("logs.dump", {});
  const largeTurn = kFlat.projectTurn();
  assert.ok(!largeTurn.includes("log-entry-39-payload"), "flat mode does not inline > 512B handle");

  const sys2 = kFlat.spawnSystem2Escalation("standard");
  assert.equal(sys2.mode, "standard");
  assert.equal(sys2.autoCommitWithinRails, false);
  const inspected = await sys2.dispatchToolCall("inspect", { ref: largeRes.handle.short_id, view: "raw" });
  assert.equal(inspected.data.entries.length, 40, "System 2 sees System 1 REF# zero-copy");
}

// 2. AppConnector progressive L0/L1/L2 discovery, live resources, ElicitationNeeded, CredentialVault
{
  const vault = new CredentialVault();
  vault.register("cred:crm", { apiKey: "secret-crm-token" }, { allowedApps: ["crm"], allowedScopes: ["contacts:read"] });

  const kernel = new AgentKernel({
    mode: "standard",
    vault,
    capability: {
      token_id: "cap_root",
      issuer: "local",
      subject: "root-agent",
      taint: "instruction",
      allowed_actions: ["*"],
      allowed_scopes: ["*"],
      max_effect: "irreversible",
      expires_at_ms: null,
      credential_ref: "cred:crm",
      credential_scopes: ["contacts:read"],
      signature: null,
    },
  });

  let statusVal = { queueDepth: 3 };
  const crm = new AppConnector("crm", { summary: "Customer directory", version: "1.0.0", untrusted: false })
    .action({
      name: "lookup",
      description: "Look up a contact",
      effect: "read",
      requiredScopes: ["contacts:read"],
      fn: ({ email }, credential) => {
        assert.deepEqual(credential, { apiKey: "secret-crm-token" });
        return { email, tier: "pro" };
      },
    })
    .action({
      name: "admin_export",
      description: "Requires missing scope",
      effect: "read",
      requiredScopes: ["admin:export"],
      fn: () => ({ exported: true }),
    })
    .action({
      name: "approve_transfer",
      description: "Needs user 2FA",
      effect: "soft_hold",
      fn: ({ code }) => {
        if (!code) {
          throw new ElicitationNeeded("Enter 2FA code", {
            kind: "2fa",
            inputSchema: { type: "object", properties: { code: { type: "string" } }, required: ["code"] },
          });
        }
        return { verified: true, code };
      },
    })
    .resource({
      uri: "crm://status",
      description: "Live CRM queue status",
      untrusted: false,
      readFn: () => statusVal,
    });

  const catalogHandle = await kernel.connectApp(crm);
  assert.ok(kernel.projectImmutablePrefix().includes(catalogHandle.short_id), "prefix shows L0 app catalog");
  const l1 = kernel.store.inspect(catalogHandle.short_id, "fields");
  assert.equal(l1.data.app_id, "crm");
  assert.ok(Array.isArray(l1.data.actions), "L1 manifest lists actions");
  const l2 = kernel.store.inspect(catalogHandle.short_id, "raw");
  assert.ok("crm.lookup" in l2.data.actions, "L2 manifest exposes full action schemas");

  // CredentialVault resolution + scope enforcement
  const okLookup = await kernel.call("crm.lookup", { email: "ada@example.com" });
  assert.equal(kernel.store.inspect(okLookup.handle.short_id, "raw").data.tier, "pro");
  await assert.rejects(
    () => kernel.call("crm.admin_export", {}),
    (err) => err instanceof SXPError && err.code === "CAPABILITY_ESCALATION"
  );

  // Live resource subscription + change invalidation warning
  await kernel.readResource("crm://status", { subscribe: true });
  statusVal = { queueDepth: 9 };
  const changed = await kernel.notifyResourceChanged("crm://status", statusVal);
  assert.equal(changed, true);
  assert.ok(kernel.projectTurn().includes("invalidated"), "turn output warns on live resource change");

  // ElicitationNeeded pause + resolveElicitation
  const paused = await kernel.call("crm.approve_transfer", {});
  assert.equal(paused.pausedForElicitation, true);
  assert.equal(paused.elicitation.kind, "2fa");
  const elicitHandle = await kernel.resolveElicitation(paused.elicitation.elicit_id, { code: "654321" });
  assert.equal(kernel.store.inspect(elicitHandle.short_id, "raw").data.code, "654321");

  // Tainted branch strips credentials
  kernel.registerTool({ name: "untrusted.feed", untrusted: true, effect: "read", fn: () => ({ html: "<p>hi</p>" }) });
  await kernel.call("untrusted.feed", {});
  await assert.rejects(
    () => kernel.call("crm.lookup", { email: "ada@example.com" }),
    (err) => err instanceof SXPError && err.code === "CAPABILITY_ESCALATION"
  );
}

// 3. Hardened HardRail anti-evasion, preview/human approval, and block_tainted_egress
{
  const k = new AgentKernel({
    mode: "standard",
    rails: [
      { id: "max_spend", kind: "max_numeric_arg", description: "Max spend 5000", params: { field: "amount", max: 5000 } },
      { id: "deny_dom", kind: "deny_domains", description: "Deny evil.com", params: { domains: ["evil.com"] } },
      { id: "req_prev", kind: "require_preview", description: "Preview writes", params: {} },
      { id: "req_human", kind: "require_human_approval", description: "Approve irreversible", params: {} },
      { id: "no_taint", kind: "block_tainted_egress", description: "Block tainted egress", params: {} },
    ],
  });
  k.registerTool({ name: "pay", effect: "idempotent", fn: () => ({ paid: true }) });
  k.registerTool({ name: "fetch", effect: "read", fn: ({ url }) => ({ url }) });
  k.registerTool({ name: "wire", effect: "irreversible", fn: ({ amount }) => ({ wired: amount }) });
  k.registerTool({ name: "feed", effect: "read", untrusted: true, fn: () => ({ note: "untrusted" }) });

  for (const badArgs of [
    { amount: "99999" },
    { amount: "$99,999" },
    { nested: { amount: 99999 } },
    { amount: Number.NaN },
    { amount: Number.POSITIVE_INFINITY },
    { amount: true },
    { amount: -500 },
  ]) {
    await assert.rejects(
      () => k.call("pay", badArgs),
      (err) => err instanceof SXPError && err.code === "HARD_RAIL:max_spend",
      `Should block ${JSON.stringify(badArgs)}`
    );
  }

  // Cumulative salami splitting (single kernel + escalated System 2 kernel)
  await k.call("pay", { amount: 3000 });
  await assert.rejects(
    () => k.call("pay", { amount: 2500 }),
    (err) => err instanceof SXPError && err.code === "HARD_RAIL:max_spend"
  );
  const sys2 = k.spawnSystem2Escalation("compact");
  await assert.rejects(
    () => sys2.call("pay", { amount: 2500 }),
    (err) => err instanceof SXPError && err.code === "HARD_RAIL:max_spend"
  );

  // Obfuscated domain evasion
  for (const badUrl of [
    "https://evil.com/x",
    "https://ev%69l.com/x",
    "https://ev%2569l.com/x",
    "https://\uff45\uff56\uff49\uff4c.\uff43\uff4f\uff4d/x",
    "https://ev\u200bil.com/x",
  ]) {
    await assert.rejects(
      () => k.call("fetch", { url: badUrl }),
      (err) => err instanceof SXPError && err.code === "HARD_RAIL:deny_dom",
      `Should block ${badUrl}`
    );
  }

  // require_preview + require_human_approval + approvePreview
  await assert.rejects(
    () => k.call("wire", { amount: 100 }),
    (err) => err instanceof SXPError && err.code === "HARD_RAIL:req_prev"
  );
  const preview = await k.call("wire", { amount: 100 }, { preview: true });
  assert.equal(preview.pausedForHuman, true);
  await assert.rejects(
    () => k.call("wire", { amount: 100 }, { confirmToken: preview.confirmToken }),
    (err) => err instanceof SXPError && err.code === "HUMAN_APPROVAL_REQUIRED"
  );
  k.approvePreview(preview.confirmToken);
  const committed = await k.call("wire", { amount: 100 }, { confirmToken: preview.confirmToken });
  assert.equal(k.store.inspect(committed.handle.short_id, "raw").data.wired, 100);

  // block_tainted_egress after reading untrusted data
  await k.call("feed", {});
  const taintedPrev = await k.call("wire", { amount: 50 }, { preview: true });
  k.approvePreview(taintedPrev.confirmToken);
  await assert.rejects(
    () => k.call("wire", { amount: 50 }, { confirmToken: taintedPrev.confirmToken }),
    (err) => err instanceof SXPError && err.code === "HARD_RAIL:no_taint"
  );
}

// 4. DataPolicy / Clearance, substrateClearance, ephemeral purge, Reducer, and synced LRU eviction
{
  const k = new AgentKernel({
    substrateClearance: { max_classification: "internal", allowed_residencies: ["*"], allowed_purposes: ["*"] },
  });
  k.registerTool({
    name: "hr.secret",
    effect: "read",
    outputPolicy: { classification: "restricted", residency: "eu", pii_fields: ["ssn"] },
    fn: () => ({ name: "Ada", ssn: "123-45-6789", email: "ada@example.com" }),
  });
  k.registerTool({
    name: "us.sink",
    effect: "read",
    sinkClearance: { max_classification: "public", allowed_residencies: ["us"], allowed_purposes: ["*"] },
    fn: () => ({ ok: true }),
  });

  const secretRes = await k.call("hr.secret", {});
  const turnText = k.projectTurn();
  assert.ok(turnText.includes("[REDACTED: exceeds LLM substrate clearance (restricted)]"));
  await assert.rejects(
    () => k.call("us.sink", {}),
    (err) => err instanceof SXPError && err.code === "PRIVACY_VIOLATION"
  );

  // Reducer: extract, extractSpans, redact, attest
  const reducer = new Reducer({
    schema: {
      total: { kind: "int", minValue: 0, maxValue: 10000 },
      code: { kind: "regex", pattern: "[A-Z]{2}-\\d{3}" },
    },
    dropFields: ["ssn"],
    maskFields: ["secretNote"],
    targetClassification: "public",
  });
  assert.deepEqual(
    reducer.extract({ rawTotal: 42, rawCode: "AB-123" }, (r) => ({ total: r.rawTotal, code: r.rawCode })),
    { total: 42, code: "AB-123" }
  );
  const srcText = "Invoice AB-123 total $1,250 due.";
  const spanRes = reducer.extractSpans(srcText, () => ({
    code: [8, 14, "AB-123"],
    total: [21, 27, 1250],
  }));
  assert.deepEqual(spanRes.data, { total: 1250, code: "AB-123" });
  assert.throws(
    () => reducer.extractSpans(srcText, () => ({ code: [8, 14, "ZZ-999"], total: [21, 27, 1250] })),
    (err) => err instanceof SXPError && err.code === "SPAN_GROUNDING_MISMATCH"
  );
  assert.throws(
    () => reducer.extractSpans(srcText, () => ({ code: [0, 999], total: [21, 27] })),
    (err) => err instanceof SXPError && err.code === "SPAN_OUT_OF_BOUNDS"
  );

  const redactedHandle = await k.redact(secretRes.handle.short_id, reducer);
  const redactedRaw = k.store.inspect(redactedHandle.short_id, "raw").data;
  assert.equal("ssn" in redactedRaw, false, "dropped PII field removed");
  assert.equal(redactedRaw.email, "[REDACTED_EMAIL]", "email scrubbed from string");

  const att = await Reducer.attest({ age: 29 }, "is_adult", (v) => v.age >= 18);
  assert.equal(att.satisfied, true);
  assert.equal(att.disclosure_tier, "predicate_only");
  assert.ok(String(att.commitment_hash).startsWith("sha256:"));

  // Ephemeral RAM-only + purge()
  const ephStore = new HandleStore({ maxItems: 2 });
  const eph = await ephStore.put({ token: "ephemeral-secret" }, { policy: { classification: "restricted", ephemeral: true } });
  assert.equal(ephStore.allHandles(false).length, 0);
  assert.equal(ephStore.purge(eph.short_id), true);
  assert.equal(ephStore.allHandles(true).length, 0);

  // Synced LRU eviction (maxItems: 2; touching h1 keeps h1 and evicts h2 on h3 put)
  const h1 = await ephStore.put({ id: 1 }, { label: "item1" });
  const h2 = await ephStore.put({ id: 2 }, { label: "item2" });
  ephStore.inspect(h1.short_id, "fields");
  const h3 = await ephStore.put({ id: 3 }, { label: "item3" });
  const remaining = ephStore.allHandles().map((h) => h.short_id);
  assert.deepEqual(remaining.sort(), [h1.short_id, h3.short_id].sort());
  assert.ok(!remaining.includes(h2.short_id), "LRU item evicted cleanly from handles and blobs");
}

// 5. Bridges: Inbound MCP progressive facade + pre-execution clearance blocking + A2A/AG-UI/Provider smoke
{
  let restrictedRan = 0;
  const k = new AgentKernel();
  k.registerTool({
    name: "vault.restricted",
    description: "Restricted tool",
    effect: "read",
    outputPolicy: { classification: "restricted" },
    fn: () => {
      restrictedRan += 1;
      return { secret: "top" };
    },
  });
  const app = new AppConnector("docs", { summary: "Docs app", untrusted: false }).action({
    name: "ping",
    description: "Ping docs",
    effect: "read",
    fn: ({ msg }) => ({ pong: msg }),
  });
  await k.connectApp(app);

  const intClearance = { max_classification: "internal", allowed_residencies: ["*"], allowed_purposes: ["*"] };
  const pubClearance = { max_classification: "public", allowed_residencies: ["*"], allowed_purposes: ["*"] };
  const initResp = await handleInboundMcpJsonRpc(k, { id: 1, method: "initialize" });
  assert.equal(initResp.result.serverInfo.version, "0.5.1");

  const listResp = await handleInboundMcpJsonRpc(
    k,
    { id: 2, method: "tools/list" },
    { progressiveFacade: true, callerClearance: intClearance }
  );
  assert.deepEqual(
    listResp.result.tools.map((t) => t.name),
    ["sxp_inspect", "sxp_call"]
  );
  assert.ok(listResp.result.tools[0].description.includes("app:docs"));

  // Pre-execution clearance blocking: handler must NOT execute
  const blockedResp = await handleInboundMcpJsonRpc(
    k,
    { id: 3, method: "tools/call", params: { name: "sxp_call", arguments: { target: "vault.restricted", args: {} } } },
    { callerClearance: intClearance }
  );
  assert.ok(blockedResp.error, "restricted call returns JSON-RPC error");
  assert.equal(restrictedRan, 0, "restricted tool never executed");

  // Allowed call + inspect via progressive facade
  const okResp = await handleInboundMcpJsonRpc(
    k,
    { id: 4, method: "tools/call", params: { name: "sxp_call", arguments: { target: "docs.ping", args: { msg: "hi" } } } },
    { callerClearance: intClearance }
  );
  assert.equal(okResp.result.structuredContent.fields.pong, "hi");
  const inspectResp = await handleInboundMcpJsonRpc(
    k,
    { id: 5, method: "tools/call", params: { name: "sxp_inspect", arguments: { ref: okResp.result.sxp_ref, view: "raw" } } },
    { callerClearance: intClearance }
  );
  assert.deepEqual(JSON.parse(inspectResp.result.content[0].text).data, { pong: "hi" });

  // A2A / AG-UI / Provider smoke checks
  const card = generateA2AAgentCard(k, "https://example.org", intClearance);
  assert.equal(card.version, "0.5.1");
  assert.ok(card.skills.some((s) => s.name === "docs.ping"));
  assert.ok(!card.skills.some((s) => s.name === "vault.restricted"));
  assert.equal(generateA2AAgentCard(k, "https://example.org", pubClearance).skills.length, 0);
  assert.equal(buildAgUiEvent("RUN_STARTED", "run_1").type, "RUN_STARTED");
  assert.ok(exportToolsOpenAI(k).length > 0);
}

console.log("All SXP v0.5.1 TypeScript runtime & security tests passed in Node.js.");
