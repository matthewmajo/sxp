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

Wire authentication proves who signed an envelope, not when. Set `freshness_window_ms` / `freshnessWindowMs` on a receiver so it rejects requests whose `payload.iat_ms` is missing or further than the window from its clock, and give the replay guard a memory of at least twice that window. Back the Python `ReplayGuard` with a `StateStore` (for example `SQLiteStateStore`) when restarts or several workers sharing a key must not reopen the replay window. The TypeScript guard is in-memory.

Tool names, tool descriptions and catalog summaries from upstream servers are flattened to one line before they enter the immutable prefix, so they cannot forge prompt sections. They remain text the model reads. Reading a connector catalog does not taint the branch, so connect only servers you would trust to write prompt text, and rely on capability limits, `ResultProjection` and rails for what their results may do. A REST `DELETE` is classed `irreversible`, so an agent needs an explicit `irreversible` grant to reach it.

Use a separate kernel/store per mutually private tenant. Per-request branches isolate execution watermarks. Reference visibility is clearance-based, and two principals with identical clearance can discover the same artifacts in a shared store. Multi-user MCP hosts should bind `caller_id` / `callerId` from authenticated transport identity.

## Local continuation and reference routing

Unified model dispatch automatically previews gated writes by default after checking that the current capability, or the original capability eligible for human ratification, permits the effect. The host owns approval and rejection. Exact continuation arguments stay in the process that created the local preview. A lease on an ephemeral branch uses in-memory storage, including when the kernel uses a durable state store. Commit checks the active branch and subject, rechecks state and policy, and consumes the lease before running the action. The target owns any atomic business precondition needed across processes.

An explicit host reference route admits a whole reference or one top-level field to a sink with configured clearance. It checks the source and sink policies, joins the source policy and taint into the branch, and evaluates the applicable rails on the resolved value. It keeps protected bytes on the host side and suppresses sink error details. Use the typed handoff for transitions between model contexts. Change model substrates and tear down temporary holds at host-controlled boundaries between calls.

Unified tool discovery checks the branch capability and the model's clearance against the tool metadata policy. The policy defaults to the output policy. Set a separate metadata policy only after reviewing the tool name, description, input schema, and effect as disclosures to the model. Invocation also requires the branch to have output clearance. Result projection and inspection enforce substrate clearance independently, withholding restricted values and field names. Unified app catalog handles contain a generic marker and discovery uses the filtered catalog.

The host can compensate a registered temporary hold for the current subject and branch. The completion receipt indicates that release and any associated spend refund succeeded. A required receipt indicates that the host needs to resolve the remaining recovery.
