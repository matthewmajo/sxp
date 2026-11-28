# Security Policy

## Threat Model Summary

SXP enforces five structural security boundaries below the model reasoning layer:

1. **Monotonic Branch Tainting:** Reading untrusted data monotonically taints the active causal branch and sheds privileged capabilities. Use `Reducer.extract()` or `Reducer.extract_spans()` on quarantined data to validate primitive fields.
2. **Attenuating Capabilities:** Attenuation preserves or narrows permissions, resource scopes, effect ceilings, and expiry. Native wire receivers intersect the incoming capability with local authority and permit read effects only.
3. **Hard Rails:** The runtime enforces receiver-configured rails before dispatch. Wire authentication covers the envelope body, including its rail declarations. The receiver evaluates its local rails. Standalone rail signatures can be checked with the signing and verification API.
4. **Receiver-Side L0 Extraction:** Untrusted senders cannot spoof summaries (`L0`); receivers extract deterministic `L0` views over `L1` and surface unprojected-field anomalies.
5. **CAS Preview Leases:** Preview leases bind confirmation to the arguments, caller, branch, expiry, and the snapshot supplied by the integration. The default snapshot contains the arguments. For atomic protection against concurrent external changes, the tool integration must use a conditional write against the external system.

## Honest Non-Goals

No wire protocol can solve:
- Subjective semantic truthfulness (the Semantic Oracle Gap).
- Soft persuasion within allowed text channels.
- Legal enforcement of cross-organizational liability.

## Reporting a Vulnerability

Please open a private security advisory on GitHub at [matthewmajo/sxp/security/advisories/new](https://github.com/matthewmajo/sxp/security/advisories/new) with reproduction steps and the affected component (`core`, `membrane`, or `profile`). Do not disclose zero-day exploits publicly before a patch is available.

Repository: https://github.com/matthewmajo/sxp

## Scoped projections and approvals

An untrusted result sheds the branch’s write authority and credential references. Field validation preserves source taint unless the host explicitly configures declassification. A host-approved handoff carries only selected fields and a policy-bound source reference.

With human-ratified egress enabled, the original capability can authorize one exact approved commit. Approval belongs to the host. Credential resolution occurs after lease validation. A model that read raw data must get a separate conversation when its host switches to a clean branch.

## Replay, freshness and upstream text

Wire authentication proves who signed an envelope, not when. Set `freshness_window_ms` / `freshnessWindowMs` on a receiver so it rejects requests whose `payload.iat_ms` is missing or further than the window from its clock, and give the replay guard a memory of at least twice that window. Back the `ReplayGuard` with a `StateStore` (Python `SQLiteStateStore`, TypeScript `FileStateStore`) when restarts or several workers sharing a key must not reopen the replay window.

The replay guard fails closed. It never forgets an ID that is still inside its TTL. Expired IDs are dropped first, and if the window is still full of live IDs it raises `REPLAY_CAPACITY_EXCEEDED` (HTTP 503) and records nothing, because evicting a live ID would let a captured envelope be replayed. The sender retries with a new envelope. The default holds 65,536 live IDs, about 218 requests per second over the 300 second TTL, so size `max_entries` / `maxEntries` for your rate. `SQLiteStateStore` and `FileStateStore` have no bound. Only requests that pass signature, integrity, routing-hint and freshness checks are recorded, so an unsigned flood cannot fill the window. A holder of the signing key can, which denies service on that guard until entries expire. That is the intended trade against silent replay.

Tool names, tool descriptions and catalog summaries from upstream servers are flattened to one line before they enter the immutable prefix, so they cannot forge prompt sections. They remain text the model reads. Reading a connector catalog does not taint the branch by default, so connect only servers you would trust to write prompt text, and rely on capability limits, `ResultProjection` and rails for what their results may do. `taint_on_catalog_read=True` (TypeScript `taintOnCatalogRead`) stores the catalog as `untrusted_data`, so inspecting it taints the branch and a later write is refused. That does not cover descriptions already mounted into tool schemas, and it has no effect in the MCP guard proxy, whose per-call branches discard taint. A REST `DELETE` is classed `irreversible`, so an agent needs an explicit `irreversible` grant to reach it.

**Tenant isolation is a deployment boundary, by design.** An `AgentKernel` and its `StateStore` are one trust domain: taint, the spend ledger, held-outcome receipts, handles, the audit log and replay memory are shared by everyone who can call that kernel. SXP has no runtime dependencies, so it ships no tenant-aware storage or authentication, and it does not present clearance labels as a wall between tenants. Use a separate kernel and store per mutually private tenant (the MCP guard proxy is one such domain). Per-request branches isolate execution watermarks. Reference visibility is clearance-based, and two principals with identical clearance can discover the same artifacts in a shared store. Multi-user MCP hosts should bind `caller_id` / `callerId` from authenticated transport identity.

## Unknown outcomes and audit anchors

**Unknown outcomes hold their spend.** A tool that fails after it may have acted, through a timeout, a dropped connection or a crash, has an unknown outcome. Refunding it would let the same money be spent again inside the cap. Only `NotCommittedError` (proof the tool did nothing) or `ElicitationNeeded` refunds. Any other failure of a call with money at stake raises `OutcomeUncertainError` (`OUTCOME_UNCERTAIN`) with a receipt, and the amount stays counted until the host checks the external system and calls `reconcile_spend(receipt, committed=...)` (TypeScript `reconcileSpend(receipt, { committed })`). Each receipt settles exactly once, and `uncertain_spend()` lists the open ones. A kernel stops dispatching spending calls (`UNCERTAIN_CAPACITY`) at 4,096 unreconciled holds. In Python the holds live in the kernel's `state_store`, so with a durable store they survive a restart. TypeScript keeps them in memory and loses them on restart. `NotCommittedError` is a claim made by the tool's integration: a tool that raises it falsely reopens the double spend, so only raise it when the tool can prove it did nothing. The MCP bridge never makes that claim for an upstream. When a credential was in play, the error carries nothing from the tool, not even as a cause. Failures of background (pending) calls report `OUTCOME_UNCERTAIN` the same way.

**Audit anchors.** The audit log is a hash chain, so it shows internal consistency and not authenticity: whoever can write the whole log can recompute every hash. Set `on_checkpoint` (TypeScript `onCheckpoint`) to receive `(root_hash, seq)` every `checkpoint_every` entries, and sign it or store it where the kernel's operator cannot rewrite it. Pass the pairs you kept to `verify_audit_chain(entries, checkpoints=...)`. Anchors expose a fully re-hashed forgery and a cut tail, back to the oldest anchor you hold. They do not expose a change made after your newest anchor, and an anchor older than the oldest entry the in-memory log still holds cannot be checked. `root_hash` is the head of the chain, not a Merkle root, and SXP does no signing or shipping itself. A failing sink never stops the kernel, so a silent sink means an unanchored log: alarm on `audit_checkpoint_failures`.

## Local continuation and reference routing

Unified model dispatch automatically previews gated writes by default after checking that the current capability, or the original capability eligible for human ratification, permits the effect. The host owns approval and rejection. Exact continuation arguments stay in the process that created the local preview. A lease on an ephemeral branch uses in-memory storage, including when the kernel uses a durable state store. Commit checks the active branch and subject, rechecks state and policy, and consumes the lease before running the action. The target owns any atomic business precondition needed across processes.

An explicit host reference route admits a whole reference or one top-level field to a sink with configured clearance. It checks the source and sink policies, joins the source policy and taint into the branch, and evaluates the applicable rails on the resolved value. It keeps protected bytes on the host side and suppresses sink error details. Use the typed handoff for transitions between model contexts. Change model substrates and tear down temporary holds at host-controlled boundaries between calls.

Unified tool discovery checks the branch capability and the model's clearance against the tool metadata policy. The policy defaults to the output policy. Set a separate metadata policy only after reviewing the tool name, description, input schema, and effect as disclosures to the model. Invocation also requires the branch to have output clearance. Result projection and inspection enforce substrate clearance independently, withholding restricted values and field names. Unified app catalog handles contain a generic marker and discovery uses the filtered catalog.

The host can compensate a registered temporary hold for the current subject and branch. The completion receipt indicates that release and any associated spend refund succeeded. A required receipt indicates that the host needs to resolve the remaining recovery.

## MCP guard proxy and inbound MCP

`McpGuardProxy` (Python) and `createMcpGuardHandler` (TypeScript) are a security boundary: an MCP client on one side, and on the other servers whose credentials the kernel holds. Everything the client can do is decided by the kernel's capability, clearance, taint, rails and result projections, not by the client.

**Caller trust.** By default every caller is untrusted. Each inbound call runs in a fresh branch that sheds write authority, so previews work and no write runs, and no approval can change that. `trusted_input=True` (`--trusted-input`, TypeScript `trustedInput`) means the operator vouches for the arguments. Preview-for-writes, human approval for irreversible tools and spend caps still apply, but taint is **not** tracked across calls, because each call's branch is discarded. Use it only when the client is not steered by untrusted content. The CLI has no human-approval channel, so an irreversible tool can never run through it. A host that wants irreversible tools embeds the proxy and wires `kernel.approve_preview` to its own UI.

**HTTP front door.** The endpoint accepts `POST` only, always requires a bearer token (compared in constant time), and checks `Content-Type`, `Content-Length` and the frame limit before it reads a body. `Host` and `Origin` are checked against allow-lists, which stops DNS rebinding and browser pages. A stalled client times out, and replies are `no-store` with no CORS headers. **Loopback is not a credential:** any local process, and any web page that can reach the port, is a caller. Binding beyond loopback needs a token and an explicit `--allowed-host`. `--allow-unauthenticated` exists for tests and sockets you control, and is never the default. TLS is the host's job. A bearer token travels in the clear on plain HTTP.

**One proxy is one security domain.** Callers of one proxy share its kernel: one taint state, one spend ledger and one handle store. A second tenant, or a second agent session whose data must stay private from the first, needs its own proxy. Reference visibility is clearance-based, so callers with equal clearance can discover each other's references.

**Upstream servers are untrusted text.** Descriptions, titles, MIME types, the catalog summary and schema prose are flattened to one bounded line (1,024 characters). A tool name or resource URI that is empty, over 256 characters, or contains a line break or control character is not imported and is listed in `rejected`. Results are stored as `untrusted_data`; the proxy's per-call branches mean that label does not carry from one call to the next (see caller trust above). A failed upstream call returns a generic failure to the model with none of the upstream's text. The bridge cannot prove an upstream did nothing, so the call's spend stays held until the host reconciles it (see "Unknown outcomes hold their spend").

**A server does not set its own effect class.** Tools default to `unverified_write` (`trust_upstream_annotations=False`), so a server that lies about `readOnlyHint` or `idempotentHint` gets no read-level treatment and no way under a read-only capability. The host decides: pin reads in `sxp.readOnlyTools` and any other effect in `sxp.toolEffects`. `trust_upstream_annotations=True` (`--trust-upstream-annotations`) believes a server's annotations, and is for a server you operate. A server's hints can only raise a tool, even above a host pin: `destructiveHint: true` is `irreversible`, `readOnlyHint: false` is at least `unverified_write`, and a higher `_meta["io.sxp/effect"]` wins. A malformed effect map is an error, never a silent default. A pin vouches for the server as you know it today, so review your pins when a server is upgraded.

**Catalog visibility.** A connector catalog snapshot is stored as public, yet it names every action and resource of its app. Over inbound MCP it is shown only to a caller cleared for all of them (the app default policy in Python, every action's output policy and every resource's data policy), so it can never reveal what `tools/list` hides from the same caller. A caller who is not cleared gets a refusal that says nothing about the catalog. The native wire and the model-facing `inspect` of a catalog are a separate surface governed by their own clearance checks.

**Credentials and pending handles.** A `token_provider` supplies token material after the taint, `credential_ref` and capability-scope gates. Tokens never enter a model frame, a handle or an error, and text the provider raises is discarded. A pending handle's status view carries no tool output and needs clearance, progress is numeric only, and a failure is a code only. Cancelling a pending call, or tearing the proxy down mid-call, keeps its spend reservation, because the upstream may already have acted.

**Limits.**
- `SXP-Target` and `SXP-Effect` sit outside the HMAC. They help gateways route, and the server only cross-checks them (`WIRE_HINT_MISMATCH`). A gateway must not treat them as authorization.
- Catalog `ttl_ms` is advisory and opt-in. A cache that ignores it, or one shared between callers, can serve stale or over-shared catalogs. The reply says `cacheScope: "private"`.
- TypeScript rail totals live in the kernel and are not durable. `FileStateStore` shares replay memory between processes on one host, and its remaining gap is inherent to expiry: two workers that first see the same already-expired ID at the same instant can both claim it. A freshness window, which the guard must cover twice over, rejects such an old envelope before it reaches the store.
- The proxy bounds frames, bodies and request time, but it does not rate-limit callers. Put a rate limit in front of an exposed endpoint.
