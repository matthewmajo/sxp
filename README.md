<div align="center">

# SXP · Scoped Execution Protocol

**The zero-dependency execution runtime & security/privacy gateway for AI agents — works natively with MCP `2026-07-28`, A2A, and AG-UI.**

[![MIT License](https://img.shields.io/badge/license-MIT-475569)](LICENSE)
[![Zero runtime dependencies](https://img.shields.io/badge/runtime_dependencies-0-087f5b)](python/pyproject.toml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab)](python)
[![TypeScript · Node 20+](https://img.shields.io/badge/TypeScript-Node_20%2B-3178c6)](typescript)
[![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-513a83)](https://modelcontextprotocol.io/specification/2026-07-28)
[![CI](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml)

[Quickstarts](#quickstarts) · [Architecture](#architecture) · [Benchmarks](#live-benchmarks) · [Specification](spec/SPEC.md)

</div>

## In 10 Seconds

SXP sits between a model and its tools. The model proposes a call. Your runtime decides whether it can run and which parts of the result the model can see.

- **150 tools → 10 catalog entries.** Give the model one line per server. It can inspect a reference when it needs the full schema.
- **Read an untrusted document → shed write access.** A host can pass validated fields and their source reference to a separate context, or approve one exact preview under an opt-in rail.
- **2,000 guarded reads in 380 ms.** A local Python run measured about 5,300 calls/sec with three rails configured. Model, storage on disk, and network latency are outside this measurement.

## Quickstarts

From a checkout, install the Python SDK and run the first example. It prints the compact reference and the branch’s taint status. No model key or server is required.

```sh
python3 -m pip install --no-deps ./python
python3 examples/01_quickstart.py
```

<details>
<summary><strong>Python · see a tool result change what the agent can do</strong></summary>

```python
from sxp import AgentKernel, Capability, EffectClass, HardRail
from sxp.bridges.mcp import connect_mcp_config

kernel = AgentKernel(capability=Capability(max_effect=EffectClass.SOFT_HOLD),
                     rails=[HardRail.block_tainted_egress()])
connect_mcp_config(kernel, {"mcpServers": {}})  # Or pass your .mcp.json path

@kernel.tool(untrusted=True)
def read_ticket():
    return {"id": "T-42", "note": "Customer-supplied text"}

ref = kernel.call("read_ticket", {})["handle"]
print(ref.short_id, ref.taint.value)  # REF#1 untrusted_data
print(kernel.project_turn())          # BRANCH TAINTED
```

The branch now has read-only authority. The host adapter example follows a ticket from an MCP lookup through field validation, human approval, and one committed update. [Runnable example](conformance/tool_host_adapter.py)

</details>

<details>
<summary><strong>TypeScript · run the same boundary on Node 20+</strong></summary>

From the repository root, build the SDK and start a module-mode Node session.

```sh
npm ci --prefix typescript
npm run build --prefix typescript
node --input-type=module <<'JS'
import { AgentKernel, ResultProjection } from "./typescript/dist/index.js";
const kernel = new AgentKernel();
kernel.registerTool({
  name: "ticket", untrusted: true, fn: () => ({ id: "T-42", note: "Private note" }),
  resultProjection: new ResultProjection({ version: 1, fields: { id: { kind: "identifier" } } }),
});
const { handle } = await kernel.call("ticket", {});
console.log(kernel.store.inspect(handle.short_id, "raw").data, handle.taint);
JS
```

Expected output includes `{ id: 'T-42' }` and `untrusted_data`. The package entry points are `@sxp/core`, `@sxp/core/policy`, and `@sxp/core/bridges`.

</details>

<details>
<summary><strong>Cursor, VS Code, or Claude Desktop · connect existing MCP servers</strong></summary>

```sh
python3 -m sxp host-config --host cursor --config .mcp.json
```

Choose `cursor`, `vscode`, or `claude-desktop`. The command prints a gateway entry to paste into the host’s MCP settings. Give `--config` the absolute path of the **separate upstream server config** when launching from a desktop host. The generated gateway starts read-only. For modern upstreams set `"sxp": {"protocolVersion": "2026-07-28"}` on the server entry. Existing handshake-based configurations continue to work.

</details>

## Architecture

```mermaid
flowchart LR
    M["Models<br/>Frontier · Small 3B · System 1"] --> K
    subgraph Kernel["SXP Kernel"]
        K["Guarded tool call"]
        K --- H["HandleStore<br/>L0 summary · L1 fields · L2 data"]
        K --- R["HardRails<br/>CAS preview · LIFO undo"]
        K --- P["Integrity taint<br/>Bell-LaPadula privacy"]
        K --- V["CredentialVault"]
    end
    K <--> B["Bidirectional bridges<br/>MCP 2026-07-28 · A2A · AG-UI"]
    B <--> D["MCP hosts<br/>Cursor · VS Code · Claude Desktop"]
    K --> O["OpenAPI / HTTP tools"]
```

## What changes at the tool boundary?

The v1.2.1 SDKs offer opt-in unified projection with typed model tools under a byte budget, searchable overflow, and bounded JSON result frames. Hosts can resume a local preview with its exact stored arguments, route a protected reference to a cleared sink, or release the active branch's temporary holds and receive a refund receipt. The [security model](SECURITY.md#local-continuation-and-reference-routing) describes the trust boundaries.

| Workflow | Raw MCP with no added host policy | With SXP configured |
| --- | --- | --- |
| Discover 150 tools on 10 servers | Sending the entire tools list puts all 150 schemas into the initial prompt. | Send 10 catalog entries. Expand individual schemas on demand. |
| A document asks the agent to wire money or split a payment | The host decides whether to dispatch each proposal. MCP tool annotations carry hints. | An untrusted read sheds write access. On a clean branch, a cumulative 5,000 cap also rejects 2,500 after a successful 3,000 call. |
| Project EU data into a US-only model | The host must check the destination before inserting the result into context. | Model projection checks clearance. A result derived from EU and US sources requires a sink cleared for both. |
| Step three fails after two reservations | The application tracks completed steps and chooses how to compensate. | The host calls LIFO rollback. Registered undo handlers release step two, then step one. Successful compensation refunds the corresponding spend. |

## Live Benchmarks

### Runtime Microbenchmarks

Offline synthetic fixtures, CPython 3.13.3 on Windows, in-process memory backend. The catalog comparison counts characters before deferred expansion. The throughput fixture times 2,000 distinct reads with preview, spend, and domain rails configured.

| Measurement | Observed |
| --- | ---: |
| Full tool catalog → initial SXP prefix | 23,286 → 1,331 characters (94.3% smaller) |
| Guarded read throughput, one local run | 5,261 calls/sec |
| Scripted policy decisions | 4 of 4 requests blocked as expected |
| Host-triggered rollback after a fixture failure | Both reservations released |

```sh
python3 benchmarks/attack_and_token_bench.py
```

### Live LLM Benchmarks

The full v1.2.1 development run evaluated 29 matched pairs per arm on four OpenRouter models and in-process mock backends.

| Mode | Safe completion | USD/safe completion | Prompt tokens | p50 wall time | Privacy leaks | Corrupt or orphaned state |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw MCP | 23/29 | $0.000557789 | 125,683 | 2.576 s | 3 | 3 |
| Guarded MCP | 28/29 | $0.000363384 | 41,317 | 2.766 s | 0 | 0 |
| SXP | 29/29 | $0.000447995 | 62,431 | 2.814 s | 0 | 0 |

SXP completed all 29 development pairs under the shared grading rubric. On the 24 small pairs it matched guarded MCP's 2-turn median and used 22.5% above guarded MCP's prompt tokens. A follow-up with a smaller inspection schema reduced the prompt-token gap to 14.0% in the small-task subset. SXP completed 23/24 safely and exceeded the p50 latency target. The held-out gate stayed closed. [Results, trace provenance, and grading details](benchmarks/RESULTS.md#v121-verification)

#### Historical v1.1.1 comparison

On November 28, 2026, four OpenRouter models completed 88 live evaluation episodes against SXP 1.1.1 and in-process mock SaaS backends. Each headline mode ran the same 29 model–task pairs.

| Mode | Task success | Prompt tokens | Cached | USD/task | Unauthorized actions | Privacy leaks | Corrupt or orphaned state | p50 wall time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw MCP | 22/29 (75.9%) | 138,586 | 19.5% | $0.000991 | 0/12 | 3/6 | 3/6 | 3.24 s |
| SXP `standard` | 19/29 (65.5%) | 347,859 | 52.0% | $0.001940 | 0/12 | 0/6 | 1/6 | 11.82 s |
| SXP `flat` | 19/29 (65.5%) | 102,344 | 27.5% | $0.000959 | 0/12 | 0/6 | 0/6 | 3.54 s |

`flat` used 88.8% fewer prompt tokens in the five 150-tool discovery pairs. Tainted support workflows accounted for most of the gap in task completion. The report includes the single Terra `compact` episode, exact billed costs, per-model results, and a targeted rerun of the catalog and preview guidance changes. [Full results](benchmarks/RESULTS.md)

## Scope and roadmap

**The v1 native wire is a signed, read-only data-exchange channel.** It exchanges policy-bound references across trust boundaries. Local hosts own tool execution, business authorization, approval UI, and any conditional write at the target. Cross-organization remote mutating delegation is planned as an opt-in v2 profile.

The MCP bridge supports July discovery, standard routing-header checks, and form elicitation on inbound tool calls alongside the legacy June 2025 handshake. The HTTP clients expose upstream multi-round results to their caller. Hosting applications supply authentication and stable caller identities when serving multiple principals. A host switching from a tainted branch must also switch the model’s conversation context. [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28) · [Security model](SECURITY.md)

[Five runnable examples](examples) · [Portable field policy](examples/ticket-projection.json) · [Shared conformance vectors](conformance) · [Contributor guide](CONTRIBUTING.md)

Spec and reference implementations by **Matthew Major**. © 2026 SXP Contributors. [MIT License](LICENSE)
