# SXP — Scoped Execution Protocol

> **A thin-waist, zero-dependency execution protocol unifying Agent-to-App (MCP superset), Agent-to-Agent (A2A), and AG-UI frontends with orthogonal data privacy, small/System 1 model support, and high-throughput in-process execution.**

[![CI](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml/badge.svg)](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Core%20Dependencies-0-brightgreen.svg)](#)
[![Spec Version](https://img.shields.io/badge/Spec-v0.6.0-informational.svg)](spec/SPEC.md)

## Why SXP

* **Thin Core (25 root exports, 0 dependencies):** Three primitives (`HandleStore`, Guarded Call Boundary, 3-Mode Cognitive Projection) in both Python (sync `call` + async `acall`) and TypeScript (`@sxp/core`).
* **Authenticated Wire Transport & Native HTTP Server:** `NDJSON` + bounded `deflate` compression, `$rails_ref` elision, HMAC-SHA256 `$sig` envelope authentication, bounded `ReplayGuard`, `AgentKernel.handle_envelope()`, `SXPHttpServer` (Python) and `createSxpFetchHandler` / `SxpHttpClient` (TypeScript).
* **Reliability & Observability:** First-class `idempotency_key` deduplication/conflict detection, CAS `PreviewLease` concurrency locks, LIFO compensating rollbacks, and a tamper-evident hash-chained audit ledger (`export_audit_log()` / `verify_audit_chain()`) with `on_event` hooks.
* **Bidirectional Compatibility With Existing Protocols (`sxp.bridges` / `@sxp/core/bridges`):**
  * **MCP (`2025-06-18`):** Import `.mcp.json` / `.cursor/mcp.json` / `claude_desktop_config.json` in one call (`connect_mcp_config`), map `ToolAnnotations` ↔ `EffectClass`, track `Mcp-Session-Id` + SSE responses, and expose SXP via a 2-tool `progressive_facade` or `python3 -m sxp host-config`.
  * **A2A (`1.0`):** Outbound `wrap_a2a_peer` + inbound `A2ABridge` (clearance-filtered Agent Card, isolated untrusted branch per task, `input-required` ↔ elicitation/approval, `tasks/cancel` → LIFO rollback, SSE).
  * **AG-UI / A2UI:** Typed runtime SSE events + declarative `ConfirmCard` / `ElicitForm`.
  * **OpenAPI / REST & LLM Providers:** `wrap_openapi_spec`, `wrap_http_endpoint`, and `export_tools_{openai,anthropic,gemini}`.
* **Built-In Integrity & Confidentiality:** Monotonic capability attenuation, branch tainting, edge-only `CredentialVault` (with reflected secret scrubbing), Bell-LaPadula `DataPolicy` / `Clearance` watermarks, LLM `substrate_clearance` gating, anti-evasion `HardRail` enforcement, `ephemeral` RAM-only mode, `purge()`, and one unified deterministic `Reducer` (`extract`, `extract_spans`, `redact`, `attest`).
* **3 Clean Model Modes:** `standard` (frontier/unseen models), `compact` (token-minimized frontier/trained models), and `flat` (small 1B–8B & System 1 models with zero-copy `spawn_system2_escalation()`).

## Install

```bash
# Python SDK & CLI (zero runtime dependencies)
pip install -e python

# TypeScript / ESM SDK (@sxp/core, zero runtime dependencies)
cd typescript && npx --yes -p typescript tsc --noEmit && npx --yes -p typescript tsc
```

## Quickstart

```python
from sxp import AgentKernel, AppConnector, EffectClass, HardRail
from sxp.bridges.mcp import connect_mcp_config

app = AppConnector("notes", summary="Local markdown notes", untrusted=False)

@app.tool(effect=EffectClass.READ)
def search_notes(query: str, limit: int = 5):
    """Search saved markdown notes."""
    return {"query": query, "limit": limit}

kernel = AgentKernel(rails=[HardRail.require_preview_for_writes(), HardRail.block_tainted_egress()])
kernel.connect_app(app)
# Import existing SaaS MCP servers in 1 line:
# connect_mcp_config(kernel, ".mcp.json")
```

## Drop Into Cursor, VS Code, or Claude Desktop

```bash
python3 -m sxp host-config --host cursor --config .mcp.json
```

## Run Tests, Examples & Conformance

```bash
# Python unit, async, privacy, interop, efficiency & conformance suite
PYTHONPATH=python python3 -m unittest discover -s python/tests -v

# Runnable examples
PYTHONPATH=python python3 examples/01_quickstart.py
PYTHONPATH=python python3 examples/02_apps_and_mcp_bridge.py
PYTHONPATH=python python3 examples/03_privacy_a2a_agui.py
PYTHONPATH=python python3 examples/04_small_system1_and_benchmarks.py

# Zero-dependency Node.js conformance & TypeScript runtime suite
node typescript/test/conformance.mjs
cd typescript && npx --yes -p typescript tsc --noEmit && npx --yes -p typescript tsc && npm test
```

## Documentation & Community

* [Specification (`spec/SPEC.md`)](spec/SPEC.md)
* [Conformance Vectors (`conformance/README.md`)](conformance/README.md)
* [Contributing Guide](CONTRIBUTING.md)
* [Security Policy](SECURITY.md)
* [Repository & Issues](https://github.com/matthewmajo/sxp)

## License

MIT — Copyright (c) 2026 SXP Contributors. Spec & reference implementation authored by Matthew Major. See [LICENSE](LICENSE).
