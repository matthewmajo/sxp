<div align="center">

# SXP — Scoped Execution Protocol

**Thin-waist, zero-dependency execution protocol unifying MCP, A2A, and AG-UI with built-in privacy, security rails, idempotency, and high-throughput efficiency.**

[![CI](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml/badge.svg)](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/matthewmajo/sxp?label=Release)](https://github.com/matthewmajo/sxp/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Core%20Dependencies-0-brightgreen.svg)](#)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](python/pyproject.toml)
[![TypeScript ESM](https://img.shields.io/badge/TypeScript-ESM-3178C6.svg)](typescript/package.json)
[![Spec v0.6.0](https://img.shields.io/badge/Spec-v0.6.0-informational.svg)](spec/SPEC.md)

[Quickstart](#60-second-quickstart) · [Architecture](#thin-waist-architecture) · [Comparison](#how-sxp-compares-to-mcp-a2a-and-ag-ui) · [Benchmarks](#verified-benchmarks) · [IDE Setup](#drop-into-cursor-vs-code-claude-desktop-or-claude-code) · [Spec](spec/SPEC.md) · [`llms.txt`](llms.txt) · [FAQ](#faq)

</div>

---

## Why SXP

Modern AI agents need **Agent-to-App** tools (MCP / OpenAPI), **Agent-to-Agent** delegation (A2A), and **Agent-to-User** streaming UIs (AG-UI / A2UI). Running those protocols raw leaves every host solving prompt bloat, indirect prompt injection, confused-deputy secret leaks, TOCTOU write drift, salami-splitting spend attacks, and cross-border PII egress from scratch.

SXP solves all of them at a **single zero-dependency thin waist** in both **Python (`sxp`, 25 root exports)** and **TypeScript (`@sxp/core`)**, while remaining **100% bidirectionally compatible** with your existing `.mcp.json`, A2A peers, AG-UI frontends, and OpenAPI services.

### Core Capabilities

* **3-Primitive Thin Core (0 Dependencies):**
  1. `HandleStore` (`REF#` SHA-256 content addressing, deterministic receiver-side `L0` summaries, lazy `L1` views, chunked `L2` raw reads, synced LRU eviction, `ephemeral` RAM-only isolation, and right-to-erasure `purge()`).
  2. Guarded Call Boundary (`call` / `acall` / `handle_envelope` with the 7-field `CoreEnvelope`, CAS `PreviewLease`, `idempotency_key`, and LIFO compensating rollbacks).
  3. 3-Mode Prefix-Cache-Safe Cognitive Projection (`standard`, `compact`, and `flat` for 1B–8B System 1 models + zero-copy `spawn_system2_escalation()`).
* **Authenticated Wire Transport & Native HTTP Server:** `NDJSON` + bounded `deflate` compression, `$rails_ref` elision, HMAC-SHA256 `$sig` envelope authentication, bounded `ReplayGuard`, `AgentKernel.handle_envelope()`, `SXPHttpServer` (Python), and `createSxpFetchHandler` / `SxpHttpClient` (TypeScript).
* **Orthogonal Integrity & Confidentiality:** Monotonic `Capability` attenuation, branch tainting, edge-only `CredentialVault` (with reflected secret scrubbing), Bell-LaPadula `DataPolicy` / `Clearance` watermarks, `substrate_clearance` LLM gating, anti-evasion `HardRail` enforcement, and unified deterministic `Reducer` (`extract`, `extract_spans`, `redact`, `attest`).
* **Tamper-Evident Audit Ledger:** Sequential SHA-256 hash-chained `export_audit_log()` / `verify_audit_chain()` with non-blocking `on_event` telemetry observers.
* **Bidirectional Bridges (`sxp.bridges` / `@sxp/core/bridges`):**
  * **MCP (`2025-06-18`):** 1-line `.mcp.json` / `.cursor/mcp.json` / `claude_desktop_config.json` import (`connect_mcp_config`), `ToolAnnotations` ↔ `EffectClass`, `Mcp-Session-Id` + SSE parsing, and a 2-tool `progressive_facade`.
  * **A2A (`1.0`):** Clearance-filtered Agent Card, isolated untrusted branch per task, `input-required` ↔ elicitation/approval, `tasks/cancel` → LIFO rollback, and SSE streaming.
  * **AG-UI / A2UI:** Typed frontend SSE events + declarative `ConfirmCard` / `ElicitForm`.
  * **OpenAPI / REST & LLM Providers:** `wrap_openapi_spec`, `wrap_http_endpoint`, and `export_tools_{openai,anthropic,gemini}`.

---

## Thin-Waist Architecture

```mermaid
flowchart LR
  Host["LLM Host or IDE (Cursor / Claude / Custom)"] -->|"standard / compact / flat"| Kernel["AgentKernel (SXP Core)"]
  UI["AG-UI / A2UI Frontend"] <-->|"SSE Events + ConfirmCard"| Kernel
  Peer["Remote A2A / SXP Peer"] <-->|"$sig NDJSON / deflate / ReplayGuard"| Kernel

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

## How SXP Compares to MCP, A2A, and AG-UI

SXP does not ask you to throw away MCP, A2A, or AG-UI—it unifies and hardens them behind one execution boundary:

| Capability | Raw MCP (`2025-06-18`) | Raw A2A (`1.0`) | Raw AG-UI | **SXP v0.6.0** |
| :--- | :--- | :--- | :--- | :--- |
| **Scope** | Agent-to-Tool / Data | Agent-to-Agent | Agent-to-Frontend | **All 3 + In-Process MAS + Bridges** |
| **Prompt Bloat Control** | Full schemas upfront | Agent Card skills | N/A | **Progressive `L0`/`L1`/`L2` + Top-K `flat` (99.3% smaller)** |
| **Prompt Injection & Taint** | Host responsibility | Host responsibility | Host responsibility | **Monotonic branch taint + quarantined `Reducer`** |
| **Write Safety / TOCTOU** | Advisory annotations | Task state only | UI confirm only | **CAS `PreviewLease` + LIFO rollback + `idempotency_key`** |
| **Spend / Domain Hard Rails** | None | None | None | **Anti-evasion `HardRail` (async race + NFKC + URL decode safe)** |
| **Data Privacy / Residency** | None | None | None | **Bell-LaPadula `DataPolicy` / `Clearance` + `ephemeral` + `purge()`** |
| **Credential Isolation** | Per-server OAuth | Auth headers | Session auth | **Edge-only `CredentialVault` + reflected secret scrubbing** |
| **Audit & Wire Auth** | JSON-RPC / TLS | JSON-RPC / TLS | SSE / TLS | **HMAC-SHA256 `$sig` + `ReplayGuard` + Merkle Audit Chain** |
| **Runtime Dependencies** | SDK + transport deps | SDK + HTTP deps | SDK + frontend deps | **0 runtime dependencies (Python & TypeScript)** |

---

## Verified Benchmarks

Measured directly by [`examples/04_small_system1_and_benchmarks.py`](examples/04_small_system1_and_benchmarks.py) and our test suites:

| Metric | Baseline | With SXP v0.6.0 | Result |
| :--- | :--- | :--- | :--- |
| **50-Tool Prompt Prefix** | `12,710 chars` (raw MCP tool list) | `95 chars` (compact catalog) | **99.3% smaller** |
| **20-Envelope Wire Batch** | `20,510 B` (raw NDJSON) | `1,568 B` (`zlib` + `$rails_ref` elision) | **92.4% smaller** |
| **In-Process Guarded Calls** | — | `1,000` calls in `38.9–51.8 ms` | **~19,200–25,700 calls/sec** |
| **External Runtime Dependencies** | — | Python stdlib / Node stdlib | **0 dependencies** |
| **Root API Surface** | — | [`python/sxp/__init__.py`](python/sxp/__init__.py) | **25 root exports** |

---

## Install

```bash
# Python SDK & CLI (Python 3.10+, zero runtime dependencies)
pip install -e python

# TypeScript / ESM SDK (@sxp/core, Node 20+, zero runtime dependencies)
cd typescript && npx --yes -p typescript tsc --noEmit && npx --yes -p typescript tsc
```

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
import { AgentKernel, AppConnector } from "./typescript/dist/index.js";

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

## Drop Into Cursor, VS Code, Claude Desktop, or Claude Code

Collapse an entire `.mcp.json` of SaaS MCP servers behind one progressive, rail-enforced SXP gateway:

```bash
python3 -m sxp host-config --host cursor --config .mcp.json
```

Supported `--host` targets: `cursor`, `vscode`, `vscode-legacy`, `claude-desktop`, `claude-code`.

---

## Run Tests, Examples & Conformance

```bash
# Python unit, async race, privacy, wire auth, bridge & conformance suite (31 tests)
PYTHONPATH=python python3 -m unittest discover -s python/tests -v

# Runnable examples
PYTHONPATH=python python3 examples/01_quickstart.py
PYTHONPATH=python python3 examples/02_apps_and_mcp_bridge.py
PYTHONPATH=python python3 examples/03_privacy_a2a_agui.py
PYTHONPATH=python python3 examples/04_small_system1_and_benchmarks.py

# Zero-dependency Node.js conformance & TypeScript strict runtime suite
node typescript/test/conformance.mjs
cd typescript && npx --yes -p typescript tsc --noEmit && npx --yes -p typescript tsc && npm test
```

---

## FAQ

<details>
<summary><strong>Does SXP replace MCP, A2A, or AG-UI?</strong></summary>

No—SXP bridges all three bidirectionally (`sxp.bridges` and `@sxp/core/bridges`). You can import existing `.mcp.json` servers with `connect_mcp_config()`, expose any SXP kernel to Cursor/VS Code/Claude via `serve_mcp_stdio()`, federate over `A2ABridge`, and stream UI state via `AGUIBridge` while enforcing SXP's capability, privacy, and rail guarantees underneath.
</details>

<details>
<summary><strong>How does SXP defend against indirect prompt injection and confused-deputy leaks?</strong></summary>

Reading `untrusted_data` monotonically taints the active causal branch, caps `max_effect <= soft_hold`, blocks tainted egress via `HardRail.block_tainted_egress()`, ignores untrusted `sender_l0_hint` summaries, and strips `credential_ref` so secrets in `CredentialVault` can never be resolved on tainted branches. To extract structured data safely, pass untrusted payloads through `Reducer.extract()` or verbatim span-grounded `Reducer.extract_spans()` on a quarantined branch.
</details>

<details>
<summary><strong>Can small (1B–8B) / System 1 models use SXP?</strong></summary>

Yes. `mode="flat"` performs top-K direct flat tool routing (`flatten_tool_name`), safely auto-inlines tiny payloads (`<= 512 B`), auto-commits bounded `SOFT_HOLD` actions with `undo_factory`, validates verbatim spans via `Reducer.extract_spans()`, and escalates zero-copy to a frontier planner via `spawn_system2_escalation()`.
</details>

<details>
<summary><strong>How can coding agents (Codex, Claude Code, Cursor, Copilot) integrate SXP quickly?</strong></summary>

Point your coding agent to [`llms.txt`](llms.txt) and [`AGENTS.md`](AGENTS.md) at the repository root—both contain exact install/test commands, architectural invariants, and copy-paste integration templates.
</details>

---

## Documentation, Conformance & Citation

* [SXP v0.6 Specification (`spec/SPEC.md`)](spec/SPEC.md) · [Core Envelope Schema](spec/schema/envelope.schema.json)
* [Cross-Language Conformance (`conformance/README.md`)](conformance/README.md) · [`vectors.json`](conformance/vectors.json)
* [LLM & Crawler Index (`llms.txt`)](llms.txt) · [Coding Agent Guide (`AGENTS.md`)](AGENTS.md)
* [Security Policy](SECURITY.md) · [Contributing Guide](CONTRIBUTING.md) · [Citation Metadata (`CITATION.cff`)](CITATION.cff)

## License

MIT — Copyright (c) 2026 SXP Contributors. Spec & reference implementation authored by Matthew Major. See [LICENSE](LICENSE).
