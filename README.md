<div align="center">

# SXP — Scoped Execution Protocol

**Guarded tool execution in Python and TypeScript, with adapters for MCP, A2A, AG-UI, and OpenAPI.**

[![CI](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml/badge.svg)](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/matthewmajo/sxp?label=Release)](https://github.com/matthewmajo/sxp/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Core%20Dependencies-0-brightgreen.svg)](#)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](python/pyproject.toml)
[![TypeScript ESM](https://img.shields.io/badge/TypeScript-ESM-3178C6.svg)](typescript/package.json)
[![Spec v1.0.0](https://img.shields.io/badge/Spec-v1.0.0-informational.svg)](spec/SPEC.md)

[Quickstart](#60-second-quickstart) · [Architecture](#thin-waist-architecture) · [Bridge coverage](#bridge-coverage) · [Measurements](#local-measurements) · [IDE Setup](#drop-into-cursor-vs-code-claude-desktop-or-claude-code) · [Spec](spec/SPEC.md) · [`llms.txt`](llms.txt) · [FAQ](#faq)

</div>

---

## Why SXP

SXP gives tool hosts one place to enforce capabilities, data policies, preview leases, and spending limits. Both SDKs have zero runtime dependencies.

### Core Capabilities

* **3-Primitive Thin Core (0 Dependencies):**
  1. `HandleStore` (`REF#` SHA-256 addressing that binds stored data, policy, taint, and expiry, deterministic receiver-side `L0` summaries, lazy `L1` views, chunked `L2` raw reads, synced LRU eviction, `ephemeral` RAM-only isolation, and right-to-erasure `purge()`).
  2. Guarded Call Boundary (`call` / `acall` / `handle_envelope` with the 7-field `CoreEnvelope`, CAS `PreviewLease`, `idempotency_key`, and LIFO compensating rollbacks).
  3. 3-Mode Prefix-Cache-Safe Cognitive Projection (`standard`, `compact`, and `flat` for 1B–8B System 1 models + zero-copy `spawn_system2_escalation()`).
* **Authenticated Wire Transport & Native HTTP Server:** `NDJSON` + bounded `deflate` compression, `$rails_ref` elision, HMAC-SHA256 `$sig` envelope authentication, bounded `ReplayGuard`, `AgentKernel.handle_envelope()`, `SXPHttpServer` (Python), and `createSxpFetchHandler` / `SxpHttpClient` (TypeScript).
* **Orthogonal Integrity & Confidentiality:** Monotonic `Capability` attenuation, branch tainting, edge-only `CredentialVault` (with reflected secret scrubbing), Bell-LaPadula `DataPolicy` / `Clearance` watermarks, `substrate_clearance` LLM gating, anti-evasion `HardRail` enforcement, and unified deterministic `Reducer` (`extract`, `extract_spans`, `redact`, `attest`).
* **Tamper-Evident Audit Ledger:** Sequential SHA-256 hash-chained `export_audit_log()` / `verify_audit_chain()` with argument hashes, result references, and optional `on_event` observers.

---

## Thin-Waist Architecture

```mermaid
flowchart LR
  Host["LLM Host or IDE (Cursor / Claude / Custom)"] -->|"standard / compact / flat"| Kernel["AgentKernel (SXP Core)"]
  Kernel -->|"AG-UI events"| UI["Frontend"]
  Peer["Remote SXP peer"] <-->|"Authenticated NDJSON"| Kernel

  subgraph Core["SXP Zero-Dependency Thin Waist"]
    Kernel --> Store["HandleStore (REF# L0/L1/L2 + Ephemeral + Purge)"]
    Kernel --> Guards["Capability + HardRail + DataPolicy + Idempotency"]
    Kernel --> Audit["Merkle Audit Chain + CAS PreviewLease + LIFO Undo"]
  end

  Kernel -->|"1-line connect_mcp_config"| MCP["MCP 2025-06-18 Servers"]
  Kernel -->|"wrap_openapi_spec"| REST["OpenAPI / REST + CredentialVault"]
  Kernel -->|"AppConnector"| Apps["Native Apps & Live Resources"]
```

---

## Bridge coverage

| Interface | Implemented |
| --- | --- |
| Native SXP wire | Read-only data exchange, with signed envelopes and receiver-side capability checks. Write execution and write previews are available through trusted host integrations. |
| MCP 2025-06-18 | Inbound JSON-RPC tool calls, discovery, resources and prompts in both SDKs. Python supports stdio serving and upstream clients over stdio and Streamable HTTP. The TypeScript upstream adapter takes a host-provided RPC function. |
| A2A JSON-RPC | Agent cards and blocking message submission, task retrieval, cancellation, and input continuation. Supports A2A 1.0 `SendMessage` and the 0.3.0 `message/send` binding. The host serves the card and RPC endpoint and authenticates callers. |
| AG-UI | Tool call and run events serialized as SSE, including state patches and interrupt outcomes. Confirm and elicitation metadata use SXP card objects. |
| OpenAPI and models | OpenAPI/REST function adapters and tool schema export for OpenAI, Anthropic, and Gemini. |

For A2A, send text parts to a bridge with a single visible skill, or select a skill using `params.message.metadata["sxp.skill"]`. Object-valued data parts become tool arguments. A regular task message can supply elicitation input. A bridge configured for trusted input previews authorized writes on initial submission and returns an input-required task. For human-gated effects, the host calls `approve_task()` or `approveTask()` before the caller sends a continuation with the task ID and a new message ID. Accepted messages with the same ID and content return the current task. A request rejected before task creation can be retried with the same ID.

Agent cards default to public clearance. With default kernel tool policies, mark the tools intended for public callers as `PUBLIC`, or configure a caller clearance appropriate for an authenticated host. Declining input uses the A2A task cancellation method. Each bridge keeps up to 4,096 tasks and 16,384 accepted message IDs in memory. Inactive tasks expire one hour after their last state update. Configure `max_tasks` and `retention_ms` in Python or `maxTasks` and `retentionMs` in TypeScript. Use a separate bridge per authenticated principal. Retrieving a task reads its artifacts under the bridge clearance and the current REF retention policy.

AG-UI sends actual argument fields when the host supplies an `argument_policy` or `argumentPolicy` that the UI clearance permits. It masks declared PII keys. Tool results render clearance-checked summaries, and a visible preview emits a confirmation interrupt with structured card metadata.

## Local measurements

Run `PYTHONPATH=python python examples/04_small_system1_and_benchmarks.py`. It prints:

- Upfront bytes for a synthetic 50-tool MCP list and an SXP prefix, plus the cost of retrieving the deferred SXP manifest.
- Identical 20-envelope batches with full or elided rails, under both uncompressed and equal-level zlib encoding.
- Median local Python call time on a small in-process echo handler.

## Install

The v1.0.0 GitHub release includes a Python wheel and an npm tarball. Both commands install the same version tested in CI.

```bash
python -m pip install "https://github.com/matthewmajo/sxp/releases/download/v1.0.0/scoped_execution_protocol-1.0.0-py3-none-any.whl"
npm install "https://github.com/matthewmajo/sxp/releases/download/v1.0.0/sxp-core-1.0.0.tgz"
```

Import `sxp` in Python and `@sxp/core` in Node.js. The Python distribution is named `scoped-execution-protocol` and provides the `sxp` CLI.

## Security defaults and upgrade notes

- An implicit kernel capability is read-only with internal clearance. To enable writes, supply an explicit capability. Default rails require preview before writes and human approval for irreversible effects. Flat-mode auto-commit requires explicit opt-in.
- Tainted branches lose credentials and retain read-only authority. Inbound wire calls are always tainted and checked against the intersection of the envelope capability and receiver policy. The native HTTP helpers require a signing secret by default. Use receiver-controlled grants per trust domain. A signer with a shared HMAC key can choose the claims it signs, subject to the receiver's limits.
- New references bind policy, taint, and expiry into their hash. Declared PII keys at any depth are masked before REF storage. A keyed tag distinguishes records whose stored values match after masking. Python requires an explicit `pii_identity_key` for persistent writes with declared PII fields. Configure it on `AgentKernel` or `HandleStore` and keep the key separate from the backend. In-memory storage generates a key by default and accepts a shared key for stable IDs across instances (`pii_identity_key` in Python, `piiIdentityKey` in TypeScript). Existing policy-bearing records remain readable. To recover distinctions already lost in older masked records, re-ingest them from their original source. Older Python blobs without policy metadata need to be re-stored with a policy for clearance-checked access.
- Version 1 retains the 0.7 canonical bytes, REF formats and core wire profile. Key ordering follows Unicode scalar values (equivalently UTF-8 bytes). RFC 8785 uses UTF-16 code units. Existing 0.7 REFs keep their IDs.
- Native, MCP and A2A inbound tool calls on a default kernel start a fresh budget at dispatch. An explicit kernel budget applies across the session and includes idle wall time. The budget checks admission to a call. Set integration timeouts for running handlers.
- Keyed retries share a five-minute, in-memory window. A full window rejects new keys. After purge or result expiry, a retry inside the window reports `IDEMPOTENCY_RESULT_UNAVAILABLE`. For multiple workers, restarts or longer retry intervals, implement durable idempotency at the target.
- TypeScript HTTP integrations pass a Fetch `Request` to `createSxpFetchHandler` and receive a standard `Response`. Custom adapters must expose a byte stream through `body`. For a Python client connecting to a 0.7 TypeScript HTTP handler, set `compress=False`. The 1.0 handler accepts deflate requests.

---

## 60-Second Quickstart

### Python

```python
from sxp import AgentKernel, AppConnector, EffectClass, HardRail
from sxp.bridges.mcp import connect_mcp_config

app = AppConnector("notes", summary="Local markdown notes", untrusted=False)

@app.tool(effect=EffectClass.READ)
def search_notes(query: str, limit: int = 5):
    """Search saved markdown notes."""
    return {"query": query, "limit": limit}

kernel = AgentKernel(
    rails=[
        HardRail.require_preview_for_writes(),
        HardRail.block_tainted_egress(),
        HardRail.max_spend(5000, "amount"),
    ]
)
kernel.connect_app(app)

# Import existing SaaS MCP servers (.mcp.json / .cursor/mcp.json) in 1 line:
# connect_mcp_config(kernel, ".mcp.json")
```

### TypeScript (`@sxp/core`)

```ts
import { AgentKernel, AppConnector } from "@sxp/core";

const app = new AppConnector("notes", { summary: "Local markdown notes", untrusted: false }).action({
  name: "search",
  description: "Search saved markdown notes",
  effect: "read",
  fn: ({ query }) => ({ query, hits: ["note-1"] }),
});

const kernel = new AgentKernel({
  mode: "standard",
  rails: [{ id: "prev", kind: "require_preview", description: "Preview writes", params: {} }],
});
await kernel.connectApp(app);
const res = await kernel.call("notes.search", { query: "sxp" }, { idempotencyKey: "search-1" });
```

---

## Project a read result

Use a result projection to select and validate the fields a read tool can publish. A projection is an opt-in host configuration. It runs after the handler returns and before its result is stored or added to model context.

For these examples, install the current checkout with `python -m pip install -e python`. For TypeScript, run `npm --prefix typescript ci` and `npm pack ./typescript`, then install the resulting archive in your project.

```python
import json
from pathlib import Path

from sxp import AgentKernel
from sxp.policy import ResultProjection

policy = ResultProjection(json.loads(Path("examples/ticket-projection.json").read_text(encoding="utf-8")))
kernel = AgentKernel()
kernel.register_tool(
    "ticket.lookup",
    lambda args: {"structuredContent": {
        "id": args["id"], "status": "open", "priority": 2, "escalated": False,
        "private_notes": "Customer history",
    }},
    untrusted=True,
    result_projection=policy,
)
result = kernel.call("ticket.lookup", {"id": "T-42"})
print(kernel.inspect(result["handle"].ref_id, view="raw")["data"])
```

```ts
import { readFileSync } from "node:fs";
import { AgentKernel } from "@sxp/core";
import { ResultProjection } from "@sxp/core/policy";

const resultProjection = new ResultProjection(JSON.parse(readFileSync("examples/ticket-projection.json", "utf8")));
const kernel = new AgentKernel();
kernel.registerTool({
  name: "ticket.lookup", untrusted: true, resultProjection,
  fn: async ({ id }) => ({ structuredContent: {
    id, status: "open", priority: 2, escalated: false, private_notes: "Customer history",
  } }),
});
const result = await kernel.call("ticket.lookup", { id: "T-42" });
console.log(await kernel.inspect(result.handle!.ref_id, "raw"));
```

Use [the policy schema](spec/schema/result-projection.schema.json) to edit a policy. `version` is `1`. `fields` allowlists required values with `bool`, `int` (safe integers with optional bounds), `enum` (explicit string values), and `identifier` (a bounded ASCII token). `source` optionally selects one object-valued key. Omitted or invalid required fields reject the result. Projection preserves the tool's `DataPolicy` and any existing branch taint. An identifier rule validates its format. The host authorizes the request and resource.

For an existing MCP proxy, place policies under `sxp.resultProjections` on a server entry, keyed by the upstream tool name. For instance, set `sxp.resultProjections.lookup` to the contents of [the example policy](examples/ticket-projection.json). The proxy returns the selected values in `structuredContent` for small results. A configured tool must be registered as read-only, and a configured name must appear in tool discovery. TypeScript hosts can pass compiled policies through `wrapMcpServer(appId, { ..., resultProjections })`.

```bash
sxp test examples/ticket-projection.json conformance/result-projection.json
sxp explain examples/ticket-projection.json saved-tool-result.json
```

`sxp test` accepts cases with `result` and `expect` keys. Use `null` for an expected rejection. `sxp explain` reports the selected field names or a rejection reason, and exits with status `1` for rejection. Both commands keep result values out of their reports. To observe runtime decisions, subscribe to the existing `on_event` or `onEvent` audit callback.

For a write that needs full effect permission even during preview, set `preview_requires_effect=True` in Python or `previewRequiresEffect: true` in TypeScript. Combine it with the existing human approval option when the host requires a decision. Hosts serving other languages can use the existing signed HTTP transport. It returns a protocol REF and a bounded view of the projected data under receiver-enforced clearance. [Native HTTP example](conformance/README.md)

---

## Route tool calls from an existing app

Use the optional host adapter to attach local and MCP connectors to the same kernel. Pass compiled projections only for read tools that need an allowlist. The adapter uses each connector's declared effects and existing data policy.

```python
from sxp.bridges import ToolHostAdapter

host = ToolHostAdapter(kernel)
host.attach(tickets, documents, result_projections={"tickets.lookup": ticket_projection})
outcome = host.invoke("tickets.lookup", {"id": "T-42"})
```

Use `await host.ainvoke(...)` in Python async runtimes.

```ts
import { ToolHostAdapter } from "@sxp/core/bridges";

const host = new ToolHostAdapter(kernel);
await host.attach([tickets, documents], { resultProjections: { "tickets.lookup": ticketProjection } });
const outcome = await host.invoke("tickets.lookup", { id: "T-42" });
```

Attach during host setup. This configures the supplied connectors in place and applies the same checks to each tool registered through the adapter. Use `coverage([...])` to compare the host's advertised tool names with the current adapter registrations.

A `result` outcome provides model-facing `data` checked against the model's clearance and a host-usable reference ID (`ref_id` in Python, `refId` in TypeScript). Keep `approval_required` outcomes and confirmation tokens in host code. Present the proposed action using the app's approval UI, then use the existing kernel approval and commit methods. An `input_required` outcome carries the kernel's elicitation request. Keep the active branch fixed while tool calls are in flight. When a model context reads untrusted full text, SXP applies its existing read-only restriction to that branch.

See the [runnable host adapter fixture](conformance/tool_host_adapter.py) for MCP over stdio, a local async function, full-text reading, and an approved write.

### Pass selected fields between host contexts

Use a reference from a tool result, or call `host.ingest_result(data)` (`host.ingestResult(data)` in TypeScript) when a provider returns a result outside your tool registry. The provider result is untrusted and stays in memory by default. Supply a data policy when the host needs specific retention or access rules. Route provider tool requests the host executes through the existing `invoke` method.

```python
source = reader_host.ingest_result(provider_result)
reader_host.kernel.inspect(source.ref_id, view="raw")  # If the reader model needs the full result
handoff = reader_host.kernel.project_handoff(
    source.ref_id, writer_host.kernel, projection=ticket_projection, extract=extract_ticket,
)
candidate = writer_host.kernel.inspect(handoff.ref_id, view="raw")["data"]
outcome = writer_host.invoke("tickets.update", candidate["fields"])
```

In TypeScript, use `sourceKernel.projectHandoff(ref, receiverKernel, projection, extract)` and await both the handoff and `receiverKernel.inspect`. Use a trusted host extractor for text, or omit it for structured results. The handoff carries `source_ref` beside the selected `fields`, inherits the source policy and expiry, and checks the receiver's clearance. Inspect the handoff in the receiving context to apply that policy there. Each context retains its existing authority. The host still verifies the target resource and handles the write approval.

---

## Drop Into Cursor, VS Code, Claude Desktop, or Claude Code

Expose tools from a configured set of MCP servers through a local stdio gateway:

```bash
python3 -m sxp host-config --host cursor --config upstream.mcp.json
```

Supported hosts are Cursor, VS Code, Claude Desktop, and Claude Code. Point `--config` at the upstream server configuration. Save the emitted gateway entry in the host's configuration.

For a locally controlled client that should perform legacy writes, add `--trusted-input --max-effect unverified_write` to the generated proxy command or to `host-config`. Request a preview with `sxp_call`, then submit the same arguments with the returned `confirm_token` in the preview fields. Each exchange has an isolated execution branch. Available authority still depends on the configured capability, target effect, and applicable rails.

For a direct connector, use `sxp serve my_module:app --trusted-input --max-effect unverified_write`. A preconfigured `AgentKernel` uses the capability from its module.

Upstream tools without effect annotations default to `unverified_write`. To run a known read-only legacy tool through a read-only proxy, add its upstream name under the server's `sxp.readOnlyTools` in the upstream JSON config. For example, `"sxp": {"readOnlyTools": ["search", "lookup"]}`. This allowlist supplies a fallback for missing effect hints. Explicit write annotations keep their effect. The wrapper options are `read_only_tools` in Python and `readOnlyTools` in TypeScript.

---

## Run Tests, Examples & Conformance

```bash
# Python unit, async race, privacy, wire auth, bridge & conformance suite
PYTHONPATH=python python3 -m unittest discover -s python/tests -v

# Runnable examples
PYTHONPATH=python python3 examples/01_quickstart.py
PYTHONPATH=python python3 examples/02_apps_and_mcp_bridge.py
PYTHONPATH=python python3 examples/03_privacy_a2a_agui.py
PYTHONPATH=python python3 examples/04_small_system1_and_benchmarks.py

# Compiled TypeScript conformance & runtime suite
cd typescript && npm ci && npm test
```

---

## FAQ

<details>
<summary><strong>How does SXP defend against indirect prompt injection and confused-deputy leaks?</strong></summary>

Reading `untrusted_data` monotonically taints the active causal branch, caps `max_effect` at `read`, blocks tainted egress via `HardRail.block_tainted_egress()`, ignores untrusted `sender_l0_hint` summaries, and strips `credential_ref` so secrets in `CredentialVault` can never be resolved on tainted branches. To extract structured data safely, pass untrusted payloads through `Reducer.extract()` or verbatim span-grounded `Reducer.extract_spans()` on a quarantined branch.
</details>

<details>
<summary><strong>Can small (1B–8B) / System 1 models use SXP?</strong></summary>

Yes. `mode="flat"` performs top-K direct flat tool routing (`flatten_tool_name`), safely auto-inlines tiny payloads (`<= 512 B`), can auto-commit bounded `SOFT_HOLD` actions with `undo_factory` when explicitly enabled, validates verbatim spans via `Reducer.extract_spans()`, and escalates zero-copy to a frontier planner via `spawn_system2_escalation()`.
</details>

<details>
<summary><strong>How can coding agents (Codex, Claude Code, Cursor, Copilot) integrate SXP quickly?</strong></summary>

Point your coding agent to [`llms.txt`](llms.txt) and [`AGENTS.md`](AGENTS.md) at the repository root—both contain exact install/test commands, architectural invariants, and copy-paste integration templates.
</details>

---

## Documentation, Conformance & Citation

* [SXP v1.0 Specification (`spec/SPEC.md`)](spec/SPEC.md) · [Core Envelope Schema](spec/schema/envelope.schema.json)
* [Cross-Language Conformance (`conformance/README.md`)](conformance/README.md) · [`vectors.json`](conformance/vectors.json)
* [LLM & Crawler Index (`llms.txt`)](llms.txt) · [Coding Agent Guide (`AGENTS.md`)](AGENTS.md)
* [Security Policy](SECURITY.md) · [Contributing Guide](CONTRIBUTING.md) · [Citation Metadata (`CITATION.cff`)](CITATION.cff)

## License

MIT — Copyright (c) 2026 SXP Contributors. Spec & reference implementation authored by Matthew Major. See [LICENSE](LICENSE).
