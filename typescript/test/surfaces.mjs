// Every catalog surface applies one visibility rule, so none reveals what another hides. Mirrors python/tests/test_catalog_surfaces.py.
//
// The fixture mixes open and restricted targets, asks every surface in every mode as a caller cleared only for `internal`, and
// searches each reply, refusals and error hints included, for markers that exist only on restricted items. Each "nothing leaked"
// assertion has a positive control (an open item, or a caller who is cleared, does see its data), so a test cannot pass by
// returning nothing. The stored catalog snapshot and its content-addressed id never change: filtering happens on read.
import assert from "node:assert/strict";
import { AgentKernel, AppConnector, SXPError, contentHash, encodeNdjsonFrame } from "../dist/index.js";
import { generateA2AAgentCard, handleInboundMcpJsonRpc } from "../dist/bridges/index.js";

const LOW = { max_classification: "internal", allowed_residencies: ["*"], allowed_purposes: ["*"] };
const HIGH = { ...LOW, max_classification: "confidential" };
const INTERNAL = { classification: "internal" };
const CONFIDENTIAL = { classification: "confidential" };
const MODES = ["standard", "compact", "flat", "unified"];
// Text that exists only on restricted items. If any of it appears, a surface leaked.
const RESTRICTED = ["secret_tool", "TOPSECRET_DESC", "secret_notes", "TOPSECRET_RES", "payroll_input", "direct_secret", "DIRECT_SECRET_DESC"];
const SECRET = "surfaces-wire-fixture";

const capability = (clearance) => ({
  token_id: "cap", issuer: "local", subject: "agent-7", taint: "instruction", allowed_actions: ["*"], allowed_scopes: ["*"],
  max_effect: "read", expires_at_ms: null, credential_ref: null, credential_scopes: [], signature: null, clearance,
});
const ok = () => ({ ok: true });

async function build(mode, { clearance = LOW, substrate, secretMetadata } = {}) {
  const app = new AppConnector("mixed", { summary: "Mixed policies" });
  app.action({ name: "open_tool", fn: ok, description: "open desc", outputPolicy: INTERNAL });
  app.action({
    name: "secret_tool", fn: ok, description: "TOPSECRET_DESC payroll export", outputPolicy: CONFIDENTIAL,
    ...(secretMetadata ? { metadataPolicy: secretMetadata } : {}),
    inputSchema: { type: "object", properties: { payroll_input: { type: "string" } } },
  });
  app.resource({ uri: "app://mixed/open", readFn: () => ({ n: 1 }), dataPolicy: INTERNAL, description: "open res" });
  app.resource({ uri: "app://mixed/secret_notes", readFn: () => ({ n: 2 }), dataPolicy: CONFIDENTIAL, description: "TOPSECRET_RES" });
  const kernel = new AgentKernel({ mode, capability: capability(clearance), ...(substrate ? { substrateClearance: substrate } : {}) });
  await kernel.connectApp(app);
  kernel.registerTool({ name: "direct_secret", effect: "read", outputPolicy: CONFIDENTIAL, ...(secretMetadata ? { metadataPolicy: secretMetadata } : {}), description: "DIRECT_SECRET_DESC", fn: ok });
  kernel.registerTool({ name: "direct_open", effect: "read", outputPolicy: INTERNAL, description: "direct open desc", fn: ok });
  return kernel;
}

/** A surface's reply as text. A refusal's wording and hint are part of the surface, so they are searched too. */
async function text(thunk) {
  try { return JSON.stringify(await thunk()); }
  catch (error) { return `${error?.constructor?.name}: ${JSON.stringify(error, Object.getOwnPropertyNames(error ?? {}))}`; }
}

const mcp = (kernel, method, params = {}, { clearance = LOW, facade = false } = {}) =>
  handleInboundMcpJsonRpc(kernel, { jsonrpc: "2.0", id: 1, method, params }, { callerClearance: clearance, progressiveFacade: facade });

function surfaces(kernel, clearance = LOW) {
  const catalog = kernel.appCatalogs.get("mixed");
  const short = catalog.short_id;
  const wire = async (target) => {
    const body = {
      causal_parent: null, capability: capability(clearance), budget: {}, effect: "read", rails: [], provenance: null,
      profile: { active: "sxp:core/0.1", supported: ["sxp:core/0.1"] }, payload: { target, args: {} },
    };
    const frame = await encodeNdjsonFrame({ ...body, id: await contentHash(body) }, undefined, SECRET);
    return kernel.handleEnvelope(frame, { signingSecret: SECRET });
  };
  return {
    "immutable prefix": () => kernel.projectImmutablePrefix(),
    "flat export": () => kernel.exportActiveTools({ flat: true }),
    "inspect catalog (l0)": () => kernel.inspect(short, "l0"),
    "inspect catalog (fields)": () => kernel.inspect(short, "fields"),
    "inspect catalog (raw)": () => kernel.inspect(short, "raw"),
    "inspect catalog (full id)": () => kernel.inspect(catalog.ref_id, "raw"),
    "project_reference": () => kernel.projectReference(short),
    "meta-tool inspect": () => kernel.dispatchToolCall("inspect", { ref: short, view: "raw" }),
    "meta-tool catalog search": () => kernel.dispatchToolCall("inspect", { ref: "catalog", query: "secret payroll" }),
    "call unknown target": () => kernel.call("nope.nope", {}),
    "read unknown resource": () => kernel.readResource("app://mixed/nope"),
    "inspect unknown uri": () => kernel.inspect("app://mixed/nope"),
    "wire unknown target": () => wire("nope.nope"),
    "mcp tools/list": () => mcp(kernel, "tools/list", {}, { clearance }),
    "mcp tools/list (facade)": () => mcp(kernel, "tools/list", {}, { clearance, facade: true }),
    "mcp resources/list": () => mcp(kernel, "resources/list", {}, { clearance }),
    "mcp resources/read catalog": () => mcp(kernel, "resources/read", { uri: `sxp://ref/${short}` }, { clearance }),
    "mcp resources/read unknown": () => mcp(kernel, "resources/read", { uri: "app://mixed/nope" }, { clearance }),
    "mcp sxp_inspect catalog": () => mcp(kernel, "tools/call", { name: "sxp_inspect", arguments: { ref: short, view: "fields" } }, { clearance, facade: true }),
    "a2a agent card": () => generateA2AAgentCard(kernel, "https://agent.local", clearance),
  };
}

const flat = (value) => JSON.stringify(value);

// Surfaces that must fail on the path under test. Without this a probe that dies earlier (a bad frame, a typo) would find no markers
// and pass for the wrong reason.
const MUST_REACH = {
  "call unknown target": /not registered/,
  "read unknown resource": /not found/,
  "wire unknown target": /not registered/,
  "mcp resources/read unknown": /not found/,
  "inspect catalog (fields)": /PRIVACY_VIOLATION|not cleared for/,
  "mcp resources/read catalog": /not cleared for/,
};

// 1. No surface reveals a restricted target, action or resource, in any mode.
for (const mode of MODES) {
  const kernel = await build(mode);
  for (const [name, thunk] of Object.entries(surfaces(kernel))) {
    const body = await text(thunk);
    // Unified mode projects no prefix and exports no catalog at all, so an empty answer there is the design, not a failure.
    if (!(mode === "unified" && name === "immutable prefix")) assert.ok(body.length > 2, `[${mode}] ${name} answered`);
    if (MUST_REACH[name] && mode !== "unified") assert.match(body, MUST_REACH[name], `[${mode}] ${name} reached the path under test: ${body.slice(0, 200)}`);
    for (const marker of RESTRICTED) assert.ok(!body.includes(marker), `[${mode}] ${name} leaked ${marker}: ${body.slice(0, 200)}`);
  }
}

// 2. The unknown-resource reply over inbound MCP is a real error that lists nothing at all.
for (const mode of MODES) {
  const reply = flat(await mcp(await build(mode), "resources/read", { uri: "app://mixed/nope" }));
  assert.match(reply, /not found/, `[${mode}] it is a real error, not an empty reply`);
  assert.ok(!reply.includes("app://mixed/secret_notes") && !reply.includes("app://mixed/open"), `[${mode}] nothing is listed`);
}

// 3. A refused catalog is a PRIVACY_VIOLATION in the same words inbound MCP uses, and it names nothing in the catalog.
for (const mode of ["standard", "compact", "flat"]) {
  const kernel = await build(mode);
  const short = kernel.appCatalogs.get("mixed").short_id;
  await assert.rejects(() => kernel.inspect(short, "fields"), (error) => error instanceof SXPError && error.code === "PRIVACY_VIOLATION" && /not cleared for/.test(error.message));
  const viaMcp = flat(await mcp(kernel, "resources/read", { uri: `sxp://ref/${short}` }));
  assert.ok(viaMcp.includes("This catalog names targets the caller is not cleared for."), `[${mode}] both layers refuse in the same words`);
}

// 4. Positive controls: open items are still named, and a caller cleared for everything sees everything on every surface.
{
  const standard = await build("standard");
  assert.ok(standard.projectImmutablePrefix().includes("direct_open") && !standard.projectImmutablePrefix().includes("direct_secret"));
  const exported = flat((await build("flat")).exportActiveTools({ flat: true }));
  assert.ok(exported.includes("direct_open") && exported.includes("open_tool"), "open targets stay in the flat export");
  assert.ok(!exported.includes("direct_secret") && !exported.includes("secret_tool"));

  for (const mode of ["standard", "compact", "flat"]) {
    const kernel = await build(mode, { clearance: HIGH });
    const short = kernel.appCatalogs.get("mixed").short_id;
    assert.ok(kernel.projectImmutablePrefix().includes("direct_secret"), `[${mode}] a cleared caller is told about the target`);
    const raw = flat(await kernel.inspect(short, "raw"));
    for (const marker of ["secret_tool", "TOPSECRET_DESC", "secret_notes", "TOPSECRET_RES", "payroll_input"]) assert.ok(raw.includes(marker), `[${mode}] cleared caller sees ${marker}`);
    assert.ok(flat(await mcp(kernel, "tools/list", {}, { clearance: HIGH })).includes("mixed.secret_tool"));
    assert.ok(flat(await mcp(kernel, "resources/read", { uri: `sxp://ref/${short}` }, { clearance: HIGH })).includes("secret_tool"));
    assert.ok(flat(generateA2AAgentCard(kernel, "https://agent.local", HIGH)).includes("mixed.secret_tool"));
  }

  // One restricted app does not hide another app's catalog.
  const kernel = await build("standard");
  const plain = new AppConnector("plain", { summary: "Plain app" });
  plain.action({ name: "lookup", fn: ok, description: "PLAIN_LOOKUP_DESC", outputPolicy: INTERNAL });
  const catalog = await kernel.connectApp(plain);
  assert.ok(flat(await kernel.inspect(catalog.short_id, "raw")).includes("PLAIN_LOOKUP_DESC"));
  assert.ok(kernel.projectImmutablePrefix().includes("app:plain") && !kernel.projectImmutablePrefix().includes("app:mixed"), "the mixed app's line would advertise a catalog that is refused");
}

// 4b. One restricted resource alone hides a catalog, and `resources/list` does not offer a catalog the caller cannot read.
{
  const filesApp = () => {
    const app = new AppConnector("files", { summary: "Files" });
    app.action({ name: "list_files", fn: ok, description: "LIST_FILES_DESC", outputPolicy: INTERNAL }); // every action is open, so only the resource clause can hide it
    app.resource({ uri: "app://files/payroll_dump", readFn: () => ({ n: 3 }), dataPolicy: CONFIDENTIAL, description: "PAYROLL_DUMP_DESC" });
    return app;
  };
  for (const mode of ["standard", "compact", "flat"]) {
    const low = new AgentKernel({ mode, capability: capability(LOW) });
    const catalog = await low.connectApp(filesApp());
    assert.equal(low.catalogVisibleTo("files", LOW), false, `[${mode}] a resource the caller may not read hides the catalog`);
    await assert.rejects(() => low.inspect(catalog.short_id, "raw"), (error) => error instanceof SXPError && error.code === "PRIVACY_VIOLATION");
    const listing = flat(await mcp(low, "resources/list"));
    for (const body of [low.projectImmutablePrefix(), flat(low.exportActiveTools({ flat: true })), listing]) {
      assert.ok(!body.includes("payroll_dump") && !body.includes("PAYROLL_DUMP_DESC"), `[${mode}] nothing names the restricted resource`);
    }
    assert.ok(!listing.includes(`sxp://ref/${catalog.short_id}`), `[${mode}] resources/list does not offer a catalog it would refuse to read`);
    assert.ok((low.projectImmutablePrefix() + flat(await mcp(low, "tools/list"))).includes("list_files"), `[${mode}] the open action is still offered`);

    const high = new AgentKernel({ mode, capability: capability(HIGH) });
    const cleared = await high.connectApp(filesApp());
    assert.equal(high.catalogVisibleTo("files", HIGH), true);
    assert.ok(flat(await high.inspect(cleared.short_id, "raw")).includes("payroll_dump"));
    assert.ok(flat(await mcp(high, "resources/list", {}, { clearance: HIGH })).includes(`sxp://ref/${cleared.short_id}`), `[${mode}] a cleared caller is offered it`);
  }
}

// 4c. Unified mode has no listing to hide a name from, so the call itself refuses what the model behind its substrate may not know.
{
  const hidden = await build("unified", { clearance: HIGH, substrate: LOW });
  await assert.rejects(() => hidden.dispatchToolCall("direct_secret", {}), (error) => error instanceof SXPError && error.code === "UNKNOWN_TARGET");
  assert.ok((await hidden.dispatchToolCall("direct_open", {})).handle, "an open target still works, so the refusal is specific");
  const visible = await build("unified", { clearance: HIGH, substrate: LOW, secretMetadata: INTERNAL });
  assert.ok((await visible.dispatchToolCall("direct_secret", {})).handle, "its metadata is declared safe for the model");
  assert.ok((await (await build("unified", { clearance: HIGH })).dispatchToolCall("direct_secret", {})).handle, "a substrate as cleared as the branch is told everything");
}

// 5. Filtering happens on read, so the stored catalog and its content-addressed id never change.
{
  const low = await build("standard");
  const high = await build("standard", { clearance: HIGH });
  assert.equal(low.appCatalogs.get("mixed").ref_id, high.appCatalogs.get("mixed").ref_id, "the id is content-addressed and clearance-free");
  const stored = flat(low.store.inspect(low.appCatalogs.get("mixed").ref_id, "raw", { clearance: HIGH }).data);
  for (const marker of ["secret_tool", "TOPSECRET_DESC", "secret_notes", "payroll_input"]) assert.ok(stored.includes(marker), `the snapshot still holds ${marker}; only reads are gated`);
}

// 6. One rule: metadataPolicy and the model's narrower clearance are honoured by every listing, not only by unified discovery.
{
  const listings = (kernel, clearance) => ({
    "immutable prefix": kernel.projectImmutablePrefix(),
    "flat export": flat(kernel.exportActiveTools({ flat: true })),
    "mcp tools/list": null,
    "a2a agent card": flat(generateA2AAgentCard(kernel, "https://agent.local", clearance)),
  });
  // Output is internal but the tool's name and description are confidential: a name can be the secret.
  for (const mode of ["standard", "flat"]) {
    const hr = new AppConnector("hr", { summary: "HR" });
    hr.action({ name: "fire_alice", fn: ok, description: "FIRE_ALICE_DESC", outputPolicy: INTERNAL, metadataPolicy: CONFIDENTIAL });
    hr.action({ name: "list_staff", fn: ok, description: "LIST_STAFF_DESC", outputPolicy: INTERNAL });
    const kernel = new AgentKernel({ mode, capability: capability(LOW) });
    const catalog = await kernel.connectApp(hr);
    kernel.registerTool({ name: "fire_bob", fn: ok, description: "FIRE_BOB_DESC", outputPolicy: INTERNAL, metadataPolicy: CONFIDENTIAL });
    const seen = { ...listings(kernel, LOW), "mcp tools/list": flat(await mcp(kernel, "tools/list")) };
    for (const [surface, body] of Object.entries(seen)) {
      for (const marker of ["fire_alice", "FIRE_ALICE_DESC", "fire_bob", "FIRE_BOB_DESC"]) assert.ok(!body.includes(marker), `[${mode}] ${surface} leaked ${marker}`);
    }
    await assert.rejects(() => kernel.inspect(catalog.short_id, "raw"), (error) => error instanceof SXPError && error.code === "PRIVACY_VIOLATION");
  }
  // The branch may read confidential data, the model behind it only internal data.
  for (const mode of ["standard", "flat"]) {
    const hidden = await build(mode, { clearance: HIGH, substrate: LOW });
    const visible = await build(mode, { clearance: HIGH, substrate: LOW, secretMetadata: INTERNAL });
    assert.ok(!hidden.projectImmutablePrefix().includes("direct_secret"), `[${mode}] the model may not learn it`);
    assert.ok(!flat(hidden.exportActiveTools({ flat: true })).includes("direct_secret"));
    assert.ok(visible.projectImmutablePrefix().includes("direct_secret"), `[${mode}] its metadata is declared safe for the model`);
    assert.ok(flat(visible.exportActiveTools({ flat: true })).includes("direct_secret"));
    await assert.rejects(() => hidden.inspect(hidden.appCatalogs.get("mixed").short_id, "raw"), (error) => error instanceof SXPError && error.code === "PRIVACY_VIOLATION");
  }
  // The rule is one function and the bridges ask it.
  const kernel = await build("standard");
  const spec = kernel.targets.get("direct_secret");
  assert.equal(kernel.metadataVisibleTo(spec, LOW), false);
  assert.equal(kernel.metadataVisibleTo(spec, HIGH), true);
  assert.equal(kernel.metadataVisibleTo(spec, HIGH, LOW), false, "the reader is narrower than the caller");
  assert.equal(kernel.catalogVisibleTo("mixed", LOW), false);
  assert.equal(kernel.catalogVisibleTo("mixed", HIGH), true);
  assert.equal(kernel.catalogVisibleTo("not-an-app", LOW), true);
  kernel.metadataVisibleTo = () => false;
  assert.deepEqual(kernel.listPublicTools(LOW), [], "inbound MCP and A2A ask the kernel, not their own copy");
  assert.deepEqual(generateA2AAgentCard(kernel, "https://agent.local", LOW).skills, []);
}

// 7. The prefix follows the active branch in every mode, and with nothing restricted it is byte-identical to the unfiltered one.
{
  for (const mode of ["standard", "compact"]) {
    const kernel = await build(mode, { clearance: HIGH });
    kernel.branch("fork", "narrow");
    kernel.branchCapabilities.set("narrow", capability(LOW));
    kernel.branch("switch", "main");
    assert.ok(kernel.projectImmutablePrefix().includes("direct_secret"), `[${mode}] main may learn it`);
    kernel.branch("switch", "narrow");
    assert.ok(!kernel.projectImmutablePrefix().includes("direct_secret"), `[${mode}] a cached prefix must not outlive a branch switch`);
    kernel.branch("switch", "main");
    assert.ok(kernel.projectImmutablePrefix().includes("direct_secret"), `[${mode}] and it comes back`);
  }
  const open = async (mode) => {
    const docs = new AppConnector("docs", { summary: "Docs" });
    docs.action({ name: "search", fn: ok, description: "Search docs", outputPolicy: INTERNAL });
    const kernel = new AgentKernel({ mode });
    await kernel.connectApp(docs);
    kernel.registerTool({ name: "ping", fn: ok, description: "Ping", outputPolicy: INTERNAL });
    return kernel;
  };
  for (const mode of ["standard", "compact", "flat"]) {
    const actual = (await open(mode)).projectImmutablePrefix();
    const unfiltered = await open(mode);
    unfiltered.metadataVisibleTo = () => true;
    unfiltered.catalogVisibleTo = () => true;
    assert.equal(actual, unfiltered.projectImmutablePrefix(), `[${mode}] ordinary kernels see no change, so prefix caches are unaffected`);
    assert.ok(actual.includes("ping"));
  }
}

console.log("Surface tests passed: one visibility rule across the prefix, flat export, catalog inspect, inbound MCP, A2A and the wire.");
