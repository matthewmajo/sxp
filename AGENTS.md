# AGENTS.md — Coding Agent Guide for SXP

This repository implements **SXP (Scoped Execution Protocol)** v2.0.0 across Python (`sxp`, PyPI `scoped-execution-protocol`) and TypeScript (npm `scoped-execution-protocol`).

## Repository Layout

- `python/sxp/` — Zero-dependency Python 3.10+ SDK, CLI (`python3 -m sxp`), and `sxp.bridges` (`mcp`, `a2a`, `agui`, `http`, `providers`).
- `python/tests/` — Unit, conformance, async concurrency, bridge, and frontier-AI security audit tests (`unittest`).
- `typescript/src/` — Zero-dependency strict TypeScript/ESM SDK (`scoped-execution-protocol`, `scoped-execution-protocol/policy`, and `scoped-execution-protocol/bridges`).
- `typescript/test/` — Node.js conformance runner (`conformance.mjs`), the compiled runtime/security test suite (`kernel.mjs`), and the lifecycle, feature, boundary and catalog-surface tests (`lifecycle.mjs`, `features.mjs`, `boundaries.mjs`, `surfaces.mjs`).
- `spec/` — Normative specification (`spec/SPEC.md`) and JSON Schema (`spec/schema/envelope.schema.json`).
- `conformance/` — Cross-language test vectors (`conformance/vectors.json`).
- `examples/` — Five runnable end-to-end Python scripts (`01_quickstart.py`–`05_durable_state_store.py`).
- `docs/` — Static GitHub Pages landing site with `llms.txt`, `robots.txt`, `sitemap.xml`, and JSON-LD metadata.

## Build, Lint & Test Commands

```bash
# Python test suite
PYTHONPATH=python python3 -m unittest discover -s python/tests -v

# Python examples & CLI smoke check
PYTHONPATH=python python3 examples/01_quickstart.py
PYTHONPATH=python python3 examples/02_apps_and_mcp_bridge.py
PYTHONPATH=python python3 examples/03_privacy_a2a_agui.py
PYTHONPATH=python python3 examples/04_small_system1_and_benchmarks.py
PYTHONPATH=python python3 -m sxp host-config --host cursor --config .mcp.json
PYTHONPATH=python python3 -m sxp test examples/ticket-projection.json conformance/result-projection.json
PYTHONPATH=python python3 conformance/tool_host_adapter.py

# Editable Python install check
python3 -m pip install --no-deps -e python

# TypeScript strict typecheck, build, conformance, and runtime tests
cd typescript && npm ci && npm test
```

## Non-Negotiable Invariants

1. **Zero external runtime dependencies:** Keep `dependencies = []` in `python/pyproject.toml` and `"dependencies": {}` in `typescript/package.json`.
2. **28 root exports:** Do not expand `python/sxp/__init__.py` `__all__` beyond its 28 core symbols.
3. **Immutable conformance vectors:** Never modify existing expected hashes in `conformance/vectors.json`.
4. **Naming rule:** Because "P" in SXP already stands for "Protocol", always write **SXP** or **SXP (Scoped Execution Protocol)** — never append the word "protocol" (with spaces, hyphens, or underscores) after "SXP".
5. **Prefix-cache safety:** Never put dynamic timestamps, counters, or session IDs inside `project_immutable_prefix()` / `projectImmutablePrefix()`.

## Minimal Integration Recipes

### Python: Connect an Existing `.mcp.json` Behind Hard Rails

```python
from sxp import AgentKernel, HardRail
from sxp.bridges.mcp import connect_mcp_config

kernel = AgentKernel(
    mode="compact",
    rails=[
        HardRail.require_preview_for_writes(),
        HardRail.block_tainted_egress(),
        HardRail.max_spend(5000, "amount"),
    ],
)
connect_mcp_config(kernel, ".mcp.json")
```

### TypeScript: Guarded Kernel + Authenticated Wire Handler

```ts
import { AgentKernel, createSxpFetchHandler } from "scoped-execution-protocol";

const kernel = new AgentKernel({
  mode: "standard",
  rails: [{ id: "prev", kind: "require_preview", description: "Preview writes", params: {} }],
});
kernel.registerTool({ name: "notes.ping", effect: "read", fn: ({ msg }) => ({ pong: msg }) });
const handler = createSxpFetchHandler(kernel, { signingSecret: process.env.SXP_SECRET! });
```
