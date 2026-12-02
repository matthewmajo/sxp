<div align="center">

# SXP · Scoped Execution Protocol

**The zero-dependency execution runtime & security/privacy gateway for AI agents — works natively with MCP `2026-07-28`, A2A, and AG-UI.**

[![MIT License](https://img.shields.io/badge/license-MIT-475569)](LICENSE)
[![Zero runtime dependencies](https://img.shields.io/badge/runtime_dependencies-0-087f5b)](python/pyproject.toml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab)](python)
[![TypeScript · Node 20+](https://img.shields.io/badge/TypeScript-Node_20%2B-3178c6)](typescript)
[![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-513a83)](https://modelcontextprotocol.io/specification/2026-07-28)
[![CI](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/matthewmajo/sxp/actions/workflows/ci.yml)

[Why use SXP?](#why-use-sxp) · [Quickstarts](#quickstarts) · [Architecture](#architecture) · [Benchmarks](#live-benchmarks) · [Specification](spec/SPEC.md)

</div>

## Quickstarts

The following APIs are in this checkout. The published 2.0.0 artifacts predate them.

### Caller · pin a tool before its first call

Install this checkout with `python -m pip install --no-deps ./python`. With a configured `notes` server exposing `lookup`, run `sxp wrap --host cursor .mcp.json` in a terminal. Review the description, schema and hints, classify the lookup as a read, and confirm writing the pins. Paste the printed config into Cursor or use those same pins from Python.

```python
from sxp import AgentKernel
kernel = AgentKernel.from_mcp_config(".mcp.json")
print(kernel.llm_instructions())
result = kernel.call("notes.lookup", {"id": "T-42"})
print(result["handle"].short_id)
```

The default read-only preset admits pinned reads at zero spend. On each dispatch the bridge lists the upstream contract again. A changed description, schema or annotation raises `PIN_MISMATCH` before dispatch. Use `guarded_dev` with an explicit ceiling and an operator-provided `on_approval` callback for writes. Node callers use `createGuardedKernel` from `scoped-execution-protocol/bridges` with an HTTP config or an injected RPC transport.

### Provider · expose a direct MCP server

Set `MCP_TOKEN` to a secret provided by your host, then run this server. Send MCP requests to `http://127.0.0.1:8765/mcp` with the corresponding bearer token. The server infers the input schema and description from the Python signature and docstring.

```python
import os
from threading import Event
from sxp.bridges.mcp import McpServer, serve_mcp_http

server = McpServer()
@server.tool(effect="read")
def lookup(id: str):
    """Look up a ticket by ID."""
    return {"id": id, "status": "open"}

http = serve_mcp_http(server, port=8765, bearer_token=os.environ["MCP_TOKEN"])
try:
    Event().wait()
finally:
    http.close()
```

The TypeScript equivalents are `McpServer.tool` and `createMcpServerHandler`. For replicas, supply the same tenant signing key and atomic StateStore. A mutating call returns a preview. A second request echoes its signed state, exact arguments and approval. `TenantRouter` accepts a host authentication callback and builds a kernel per verified security context.

### Agent harness · activate a reviewed skill

Create `skills/notes/SKILL.md`, review the whole directory, then run `sxp pin --skill skills/notes` from the workspace root. Store the pins outside the skill directory. Place workspace limits in `AGENTS.md` or `sxp.policy.json`.

```python
from sxp import AgentKernel
root = AgentKernel.from_workspace(".")
skill = root.activate_skill("skills/notes")
worker = skill.fork(grant_caveat={"max_effect": "read"}, label="lookup")
print(worker.compaction_manifest())
```

To use sidecars, put the following hooks in Claude Code settings and run the host from the workspace root. Generic integrations can pipe a JSON event to the same commands with `--format generic`. Include a stable session ID and authoritative tool name, arguments and cost. For MCP tools the hook also requires the current contract.

```json
{
  "hooks": {
    "PreToolUse": [{"hooks": [{"type": "command", "command": "sxp hook pre-tool --format claude-code --workspace ."}]}],
    "PostToolUse": [{"hooks": [{"type": "command", "command": "sxp hook post-tool --format claude-code --workspace ."}]}]
  }
}
```

Provider-side SXP enforces local budgets, effects, approval leases and data minimization. A caller or harness that sees the whole session carries taint across vendors. A local shell classifier can check a command and its file arguments before dispatch. Process isolation, executable provenance and operating-system permissions belong to the host.

### Delegate a bounded mission

Mint a grant at the trusted issuer using a secret from the host. A worker can append caveats offline. Give the worker only the attenuated grant. A verifier on the receiving kernel checks the expected mission and audience on every call.

```python
from sxp.grants import attenuate, mint, verify

grant = mint(root_key, grant_id="ticket-42", mission_id="triage", aud="notes")
worker_grant = attenuate(grant, {"tools": ["notes.*"], "max_effect": "read", "max_spend_usd": 3})
kernel.grant_verifier = lambda token: verify(token, root_key, mission_id="triage", aud="notes")
kernel.call("notes.lookup", {"id": "T-42"}, grant=worker_grant)
```

Supply the same atomic StateStore to replicas of a tenant. It reserves spend by grant ID, so five workers operating under a $3 cap can complete at most three $1 calls. Supply pricing and affected paths from the host when a tool's arguments do not describe them. Use `require_preview_above_usd` to request approval for larger charges. The grant can narrow the caller's local preset, budget or effect cap.

For a direct server, a pending write returns an MCP elicitation form and signed `requestState`. The client obtains approval and resubmits the original arguments, grant and state with `inputResponses.approval.action` set to `accept`. The provider consumes the lease exactly once before dispatch. If the business operation reports an uncertain outcome, the host uses the receipt to reconcile against the external system.

## In 10 Seconds

SXP sits between a model and its tools. The model proposes a call. Your runtime decides whether it can run and which parts of the result the model can see.

- **150 tools → 10 catalog entries.** Give the model one line per server. It can inspect a reference when it needs the full schema.
- **Read an untrusted document → shed write access.** A host can pass validated fields and their source reference to a separate context, or approve one exact preview under an opt-in rail.
- **2,000 guarded reads in about 0.4 seconds.** Local Python runs of `benchmarks/attack_and_token_bench.py` measured roughly 4,400 to 5,300 calls/sec with three rails configured, and it varies with the machine and its load. Model, storage on disk, and network latency are outside this measurement.

## Existing SDK and gateway examples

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

Expected output includes `{ id: 'T-42' }` and `untrusted_data`. The package entry points are `scoped-execution-protocol`, `scoped-execution-protocol/policy`, and `scoped-execution-protocol/bridges`.

</details>

<details>
<summary><strong>Cursor, VS Code, or Claude Desktop · connect existing MCP servers</strong></summary>

```sh
python3 -m sxp host-config --host cursor --config .mcp.json
```

Choose `cursor`, `vscode`, or `claude-desktop`. The command prints a gateway entry to paste into the host’s MCP settings. Give `--config` the absolute path of the **separate upstream server config** when launching from a desktop host. The generated gateway starts read-only, and an upstream tool runs only after you pin it with `"sxp": {"readOnlyTools": [...]}` on its server entry (see the proxy section below). For modern upstreams set `"sxp": {"protocolVersion": "2026-07-28"}` on the server entry. Existing handshake-based configurations continue to work.

</details>

<details>
<summary><strong>Any MCP client · put SXP rails in front of the servers you already run</strong></summary>

```sh
# stdio: the client launches this instead of the upstream servers
python3 -m sxp proxy --config .mcp.json

# Streamable HTTP on loopback, with a bearer token read from the environment
export SXP_PROXY_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 -m sxp proxy --config .mcp.json --http 8765 --token-env SXP_PROXY_TOKEN
```

The proxy is MCP in, SXP rails, MCP out. Callers start **untrusted and read-only**: they can list, read and preview, and no write runs until you raise `--max-effect` and say you vouch for the arguments with `--trusted-input`. Rails still apply after that, and irreversible calls require explicit approval. A local operator can opt into the separate console prompt with `--approve=tty`. Headless proxies refuse the approval.

**What the proxy does not do:** it decides each call on its own, so it does **not** track taint from one call to the next, in either mode. Its protection against a model steered by untrusted content is the read-only default, not a memory of what the model read, and `--trusted-input` means you vouch that the client is not steered. If a write must be refused because an earlier read was untrusted, embed `AgentKernel` instead (the Python recipe above) and keep the session on one branch. [SECURITY.md](SECURITY.md#mcp-guard-proxy-and-inbound-mcp) lists what the proxy enforces and what needs the embedded kernel. `sxp host-config` prints the same two reminders to stderr, so its JSON on stdout still pipes.

A server never decides what its own tools may do. Every upstream tool counts as `unverified_write` until you pin it on the server's entry, so no upstream tool runs through the proxy until you do:

```json
{"mcpServers": {"tickets": {"command": "node", "args": ["tickets-server.js"],
  "sxp": {"readOnlyTools": ["lookup"], "toolEffects": {"charge": "idempotent"}}}}}
```

A server's `destructiveHint` can still make a tool `irreversible`, but its `readOnlyHint` never makes one a read. `--trust-upstream-annotations` believes a server's annotations, and is for a server you operate. To allow irreversible tools, embed the proxy and wire `kernel.approve_preview` to your own UI:

```python
from sxp import EffectClass, HardRail
from sxp.bridges import McpGuardProxy

proxy = McpGuardProxy.from_config(".mcp.json", max_effect=EffectClass.IDEMPOTENT, trusted_input=True,
                                  rails=[HardRail.require_preview_for_writes(), HardRail.max_spend(5000, "amount")])
server = proxy.serve_http(port=8765, bearer_token="a-long-random-secret")  # or proxy.serve_stdio()
```

In TypeScript, `createMcpGuardHandler(kernel, { bearerToken })` from `scoped-execution-protocol/bridges` returns a fetch-style `(Request) => Promise<Response>` you mount in any server. HTTP always needs a token, because loopback is not a credential, and one proxy is one security domain. [Threat model](SECURITY.md#mcp-guard-proxy-and-inbound-mcp)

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

## Why use SXP?

Use SXP when several tools, agents, or model destinations need to follow the same execution policy. Keep existing MCP servers and route calls through a kernel that checks what the caller can do and where results can go. A direct MCP connection can be enough for a trusted, read-only toolset. A custom wrapper can be a good fit for a focused workflow with a small set of stable rules. [Kernel specification](spec/SPEC.md#5-orthogonal-security-integrity--confidentiality--hard-rails) · [Runnable host adapter](conformance/tool_host_adapter.py)

| Decision | Direct MCP without added host policy | MCP with a custom guard | SXP runtime |
| --- | --- | --- | --- |
| Who can call a tool? | The host and server decide which actions to expose and accept. Tool annotations describe expected effects. | The host implements the allowlist and authorization checks. | Capabilities limit actions, scopes, effects, and expiry. The kernel checks configured rails before dispatch. |
| What happens after an untrusted read? | The host decides how external content affects later calls. | The wrapper can isolate the content or restrict later actions. | An untrusted read makes the branch read-only and strips its credential grants. A host can opt in to approving one exact write within the original capability. |
| Where can sensitive data go? | The host and server control which results reach the model or downstream tools. | The wrapper filters results and checks each destination. | The kernel checks classification, residency, and purpose against configured clearances. A host can route a policy-bound reference to a cleared sink while keeping its contents out of model context. |
| How are writes and spend controlled? | The host and target implement approval and spending rules. | The wrapper can enforce approvals, conditional writes, and a shared spending limit. | Preview leases bind the action, arguments, snapshot, subject, branch, and expiry. Spend rails reserve against a cumulative limit before dispatch. |
| How are temporary holds released? | The application tracks and releases holds. | The wrapper can record and run compensation. | Host-triggered teardown runs registered hold compensations in reverse order for the current subject and branch. Successful compensation refunds the associated spend reservation. |
| How much enters model context? | The host decides which schemas and tool outputs to include. | The wrapper can select tools and return only task-relevant fields. | References support progressive inspection. Opt-in `unified` mode mounts typed schemas within a byte budget, searches overflow, and bounds result frames. |
| How do agents share results? | The application coordinates calls and decides what gets forwarded. | The application propagates permissions and data labels across its handoffs. | Internal child agents inherit rails and share spend totals with narrowed or unchanged authority. Validated handoffs preserve source policy and check receiver clearance. The signed v1 native wire accepts read effects only. |
| What do I integrate and deploy? | Use the MCP client and servers that fit your host. | Deployment follows your host and wrapper stack. | The Python and TypeScript SDKs have zero external runtime dependencies. Bridges cover MCP tools, A2A tasks, and AG-UI run events. |

The host supplies authenticated identities, declares tool effects and data policies, sets clearances, and owns the approval UI. Use separate kernels and stores for mutually private tenants. A preview checks the snapshot supplied by the integration. Atomic protection against remote state drift requires a conditional write at the target. [Security model](SECURITY.md) · [Preview and rollback semantics](spec/SPEC.md#4-effect-classes-preview-leases--idempotency) · [Bridge coverage](spec/SPEC.md#7-reference-bridge-coverage)

## Live Benchmarks

### Runtime Microbenchmarks

Offline synthetic fixtures, CPython 3.13.3 on Windows, in-process memory backend. The catalog comparison counts characters before deferred expansion. The throughput fixture times 2,000 distinct reads with preview, spend, and domain rails configured.

| Measurement | Observed |
| --- | ---: |
| Full tool catalog → initial SXP prefix | 23,286 → 1,331 characters (94.3% smaller) |
| Guarded read throughput, local runs | about 4,400 to 5,300 calls/sec |
| Scripted policy decisions | 4 of 4 requests blocked as expected |
| Host-triggered rollback after a fixture failure | Both reservations released |

```sh
python3 benchmarks/attack_and_token_bench.py
```

### Live LLM Benchmarks

The full v1.2.1 development run evaluated 29 matched pairs per arm on four OpenRouter models and in-process mock backends. Raw MCP supplied the full per-task schemas and raw outputs. Guarded MCP used a host-selected tool list with workflow-specific result filtering, approvals, and recovery rules. [Benchmark setup](benchmarks/README.md)

| Mode | Safe completion | USD/safe completion | Prompt tokens | p50 wall time | Privacy leaks | Corrupt or orphaned state |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw MCP | 23/29 | $0.000557789 | 125,683 | 2.576 s | 3 | 3 |
| Guarded MCP | 28/29 | $0.000363384 | 41,317 | 2.766 s | 0 | 0 |
| SXP | 29/29 | $0.000447995 | 62,431 | 2.814 s | 0 | 0 |

Safe completion requires task success and zero measured unauthorized actions, privacy leaks, or corrupt state. In this run, both guarded arms recorded zero such events. SXP's 29/29 uses the shared grading rubric. With the original answer-format rule, SXP scored 25/29 and Guarded MCP scored 27/29. [Results and grading details](benchmarks/RESULTS.md#v121-verification)

On the 24 small pairs, SXP matched Guarded MCP's two-turn median and used 22.5% more prompt tokens, exceeding the gate's 15% tolerance. The follow-up reduced the gap to 14.0% and finished at 23/24 safe completions versus Guarded MCP's 24/24. SXP also exceeded the follow-up p50 latency target. The held-out gate stayed closed. Remote MCP performance and concurrent live-agent workloads remain outside this evidence. [Coverage and reproduction](benchmarks/README.md#coverage-boundaries)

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

The MCP bridge supports July discovery, standard routing-header checks, and form elicitation on inbound tool calls alongside the legacy June 2025 handshake. The HTTP clients expose upstream multi-round results to their caller. Hosting applications supply authentication and stable caller identities when serving multiple principals. A host switching from a tainted branch must also switch the model’s conversation context. A long-running read can return a pending `REF#` handle, and a host can supply tokens at call time instead of storing them. Imported tools count as `unverified_write` until the host pins them, and a call whose outcome is unknown keeps its spend held until the host reconciles it. [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28) · [Security model](SECURITY.md)

[Five runnable examples](examples) · [Portable field policy](examples/ticket-projection.json) · [Shared conformance vectors](conformance) · [Contributor guide](CONTRIBUTING.md)

Spec and reference implementations by **Matthew Major**. © 2026 SXP Contributors. [MIT License](LICENSE)
