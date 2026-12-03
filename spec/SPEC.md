# SXP (Scoped Execution Protocol) Specification — v1.0

**Author:** Matthew Major  
**License:** MIT (`SXP Contributors`)  
**Status:** Normative Reference Specification (`v1.0.0`)

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** in this document are to be interpreted as normative requirements.

---

## Version 1 compatibility

The 2.x compatibility contract covers the 28 Python `sxp.__all__` exports, documented public SDK, policy (`sxp.policy`) and bridge methods, the TypeScript `scoped-execution-protocol`, `scoped-execution-protocol/policy` and `scoped-execution-protocol/bridges` entry points, the core envelope, canonical bytes, and REF formats. Patch and minor releases preserve these interfaces for supported inputs. Additive options, profiles and diagnostic codes may appear in minor releases. Private helpers, stack traces and human-readable error text are implementation details.

Version 1.0 uses the 0.7 wire profile `sxp:core/0.1`, signature input and REF prefixes. Peers negotiate profiles independently of SDK release numbers. The shared vectors pin UTF-8 canonical bytes, including a supplementary-plane key whose order differs under RFC 8785. Implementations MUST preserve these bytes across 2.x. A future incompatible identity encoding requires a new format discriminator. Older policy-bearing REFs retain their identities.

## Embedded execution profiles

### Caller contracts and approvals

`sxp.pins.json` version 1 has two object sections, `servers` and `skills`. Each server maps original tool names to a reviewed effect and four lowercase hex SHA-256 digests. Tool and skill pins MUST carry `hash_alg: "sha256"` and verifiers MUST enforce their hash algorithm allowlist. Re-review and regenerate pins missing this field. Implementations MUST compare the current upstream contract immediately before dispatch. The contract is the canonical JSON object with domain `sxp-tool-contract-v1`, original name, description (default empty string), inputSchema and annotations (default empty object). Component records have a `value` field and domains `sxp-tool-description-v1`, `sxp-tool-schema-v1` and `sxp-tool-annotations-v1`. A changed or missing contract MUST refuse execution with `PIN_MISMATCH`. A hidden tool's identity MUST remain private. Re-listing detects observable catalog changes. The upstream still controls its implementation between listing and calling.

`read_only` has a zero-dollar ceiling. `guarded_dev` requires an explicit maximum. Both intersect reviewed effects with upstream indications of higher risk. A host may supply a JIT pin reviewer and a separate approval callback. A positive decision authorizes one preview of the exact call. The Python proxy supports interactive review on a separate console with `--approve=tty`.

| Outbound effect | readOnlyHint | destructiveHint | idempotentHint | openWorldHint default |
| --- | --- | --- | --- | --- |
| read, sxp_inspect | true | false | true | false |
| idempotent | false | false | true | true |
| soft_hold, best_effort_undo | false | false | false | true |
| unverified_write, irreversible, sxp_call | false | true | false | true |

Every tool in an outbound MCP listing MUST contain all four JSON booleans. A host can override the open-world bit. Inbound hints remain untrusted by default.

### Mission grants and shared state

The issuer computes HMAC-SHA256 of canonical JSON with domain `sxp-grant-v1` and the grant ID, mission ID, audience, `alg` and `kid`. A holder appends a caveat by computing HMAC-SHA256 with the previous raw signature bytes as key over canonical JSON containing domain `sxp-grant-caveat-v1`, `alg`, `kid` and `caveat`. The verifier MUST authenticate the chain, expected audience and mission. Malformed and expired grants MUST fail closed. A host can supply its own verifier.

Core uses HMAC-SHA256 and SHA-256 and implements no RSA or elliptic-curve primitives. Mission grants, portable preview leases and transfer descriptors MUST sign explicit `alg` and `kid` fields. The built-in algorithm allowlist defaults to `["hmac-sha256"]`. Signing and verification MUST reject HMAC keys shorter than 32 bytes. Verify only with the key identified by `kid`, using `default` for the single-key form. Tokens lacking either field MUST be reissued.

The `GrantVerifier` hook receives JSON grants under the configurable 16 MiB default frame limit. Hosts can select a bound that fits their signature encoding and validate algorithms and keys for schemes such as ML-DSA, SLH-DSA or hybrid signatures. Keep these signatures in JSON bodies. HTTP deployments SHOULD terminate TLS 1.3 with hybrid post-quantum key exchange where supported.

Numeric ceilings (`exp`, `max_spend_usd`, `require_preview_above_usd`) intersect by minimum. The effect order is read, idempotent, soft_hold, best_effort_undo, unverified_write, irreversible. Each tools, allowed_paths or allowed_substrates list MUST admit the operation independently of every other list. The host supplies an authoritative quote and the affected paths. Exceeding an effect ceiling denies the call. Exceeding an approval threshold requires a preview. Any wider capability, tenant limit or rail continues to apply.

Replicas MUST reserve cumulative spend by grant ID before dispatch and MUST retain charges of uncertain outcome until reconciliation. Money in grant and provider ledgers uses integer millionths of a dollar. The StateStore grant reservation helper and kernel MUST debit the same grant ID in these units. SQLite uses immediate transactions. Node's FileStateStore uses exclusive lockfiles, bounded acquisition, recovery of abandoned local process locks and atomic replacement. Use these stores on a filesystem shared by processes on the same host. Distributed deployments need a shared transactional adapter. The store contract probe accepts a reopen callback to exercise restart durability. Run it on a dedicated test store. Reference adapters are in `examples/stores/`.

### Stateless provider profile

Registered tools default to unverified_write. The shorthand write selects that effect. The server derives a deterministic visible catalog with private cache scope and a TTL in milliseconds. Advisory method, name and effect headers MUST agree with the request. The direct HTTP profile supports handshake-free requests. Authenticate the caller at the boundary. TenantRouter isolates the verified tenant, subject and capability context and tears down evicted kernels. A replicated tenant needs a stable tenant-specific state namespace and signing key. Edge hosts provide bearer authentication and resource metadata for authorization challenges.

A pending operation returns HTTP 200 with `resultType="input_required"`, a bounded approval request and signed `requestState`. Resume by sending the same tool, arguments and grant with that state and `"inputResponses":{"approval":{"action":"accept"}}`. The verifier checks HMAC-SHA256 of canonical JSON under `sxp-preview-lease-v1`, binding lease_id, grant_id, principal, tool, args_sha256, quoted_cost_usd, idempotency_key, exp, alg and kid. The argument digest uses `sxp-args-v1`. Check the current tool, tenant and preview binding, then atomically consume the lease before dispatch. Replay and drift MUST refuse the side effect. A proven validation rejection refunds the hold. An unknown outcome retains a receipt. Business handlers MUST use idempotency in downstream systems when independent retries are possible.

Pass a returned `sxp-ref://` URI or a local `REF#` alias to a registered accepts_ref sink. The runtime MUST verify caller, sink and substrate clearance before passing raw data to the handler. Private raw fields retained for a pipe are local to the producing runtime. A multi-host transfer requires host-managed storage and transport. TransferDescriptor HMACs bind grant_id, content_sha256, policy, allowed_origins, short expiry, alg and kid under `sxp-transfer-v1`. Digest content with `sxp-content-v1`. Verification performs no network access.

### Workspace and skill governance

`fork` inherits taint and narrows authority, while sharing spend, single-use authorization state and audit history. `join` imports selected references and propagates taint by default. Pinned references survive ordinary eviction. `compaction_manifest` emits pinned short references, classifications, remaining budget and branch taint in deterministic order. Its size scales with the number of pins. A checkpoint captures scoped authority, taint and pinned references. `branch_from` restores those into a child while reading spend, receipts, nonces, consumed previews and audit history from the current ledger.

`AGENTS.md` and `SKILL.md` can contain a fenced `sxp-policy` JSON object. The workspace companion is `sxp.policy.json`. The skill companion is `sxp.skill.json`. Fields are protected_paths, allowed_paths, blocked_commands, max_spend_usd, max_effect, allowed_tools, allowed_mcp_servers and redact_fields. Declarations intersect. Each allowlist must permit the request, any blocklist can forbid it, and ceilings take the minimum. Invalid JSON or an unknown policy field fails closed. Freeform prose and YAML frontmatter have no executable meaning.

```json
{"allowed_tools":["Read","notes.lookup"],"allowed_paths":["src"],"max_spend_usd":0,"max_effect":"read","redact_fields":["email"]}
```

A skill bundle hashes canonical JSON with domain `sxp-skill-bundle-v1` and a sorted `files` array. Each element contains a relative POSIX path and the SHA-256 of its raw file bytes. Symlinks are refused. Verifying the bundle covers executable files and resources as well as SKILL.md. Unpinned, injected or modified files block activation with `SKILL_PIN_MISMATCH`.

Sidecars accept a JSON event on stdin and write one JSON decision on stdout. The generic format uses exit 2 for deny and 0 for allow or ask. Claude Code receives its decision in hookSpecificOutput. Keep state and reviewed policy files under host control. A successful post-tool invocation stores redacted output and carries taint forward. A host MUST honor the pre-tool decision and route model-visible output through the post-tool result. Shell classification confines resolved file arguments and allows read status only for enumerated commands and flags. It provides defense in depth. Operating-system sandboxing is a host responsibility.

## 1. Thin-Waist Architecture & Hourglass Rule

SXP defines guarded execution and data exchange across agent and tool boundaries. The reference SDKs provide adapters for MCP, A2A, and AG-UI.

1. **Content-Addressed Handle Store (`REF`):** SHA-256 addressing that binds security metadata with deterministic receiver-side `L0` summaries, lazy `L1` views (plus key slicing), chunked `L2` raw reads, synced LRU eviction, per-`REF` confidentiality ACLs, `ephemeral` RAM-only isolation, and right-to-erasure `purge()`.
2. **Guarded Call Boundary (`call` / `acall` / `handle_envelope`):** Enforces the 7-field Core Envelope (`causal_parent`, `capability`, `budget`, `effect`, `rails`, `provenance`, `profile` + `payload`) with Trust-Boundary Elision in-process and authenticated `NDJSON` (+ bounded `deflate`/`zlib` compression, `$rails_ref` elision, `$sig` HMAC-SHA256 authentication, and `ReplayGuard`) across network boundaries.
3. **3-Mode Prefix-Cache-Safe Cognitive Projection:**
   - `standard`: Frontier/unseen models (3 progressive meta-tools `inspect`, `call`, `branch`, cached 4-line orientation header, `L0` app catalogs).
   - `compact`: Token-minimized frontier/trained models (zero orientation header, terse tags).
   - `flat`: Small (1B–8B) & System 1 models (zero-hop top-K flat tool routing, `512 B` safe auto-inlining, opt-in bounded `SOFT_HOLD` auto-commit, zero-copy `spawn_system2_escalation()`).
   - In every mode the immutable prefix **MUST NOT** contain dynamic values, and text from rails, tool names, tool descriptions and catalog summaries **MUST** be flattened to a single line first (each run of C0 control characters, `DEL`, `NEL`, `LS` and `PS` becomes one space), so upstream text cannot open its own line or section.

**Hourglass Rule:**
- Domain extensions **MUST** live in pluggable profiles (`profile.active`, `profile.supported`), never as Core Envelope bloat.
- Profiles **MUST NOT** weaken or override Core Envelope invariants (**Invariant Dominance**: keys such as `bypass_rails`, `override_taint`, `clear_taint`, `disable_budget`, `downgrade_effect` **MUST** be rejected pre-flight with `INVARIANT_DOMINANCE_VIOLATION`).

---

## 2. Canonical JSON & Content Addressing

1. Canonical JSON **MUST** serialize objects with UTF-8 lexicographically sorted keys and no insignificant whitespace (`,`, `:` separators), preserving non-ASCII characters unescaped where UTF-8 valid.
2. JSON numbers **MUST** use finite IEEE-754 binary64 values with the shortest round-tripping decimal representation. Use plain decimal for magnitudes from `1e-6` inclusive to `1e21` exclusive and exponent form outside that range. Normalize negative zero to `0`. Applications requiring exact large integers **SHOULD** transmit them as strings.
3. Content hashes **MUST** be `sha256:<lowercase-64-hex>` over the UTF-8 canonical JSON bytes.
4. REF IDs **MUST** hash a version prefix followed by the UTF-8 canonical JSON record containing `payload`, `policy`, `taint`, and `expires_at_ms`. The policy includes its default fields. Effective expiry is the earliest explicit deadline or policy TTL deadline, or `null`.
   - Without declared PII fields the prefix is `SXP-REF/1\n`.
   - With declared PII fields the prefix is `SXP-REF/2\n`. Compute `pii_tag` as the lowercase hex HMAC-SHA256 of the prefix followed by the canonical record with the original payload and before the tag is added. Use a secret identity key of at least 32 bytes. Then mask the payload, add `pii_tag`, and hash the stored record with the prefix to produce the REF ID. Keep the key outside the reference backend. Readers can verify a stored record against its REF ID without the key. Stable IDs for repeated writes across instances require the same key.
5. Re-storing an identical payload under different taint, policy, or expiry **MUST** yield a separate reference. Storage backends **MUST** preserve access policy for new persisted references. Clearance-checked reads of legacy blobs lacking policy metadata **MUST** fail closed.
   - A store **MUST NOT** silently use a transient key for PII-bearing writes to a persistent backend. An explicit stable key meets this requirement and is required by the Python SDK. Reads and deletions by existing REF ID do not require that key.
6. Untrusted `sender_l0_hint` summaries **MUST** be ignored when `taint == "untrusted_data"`; receivers **MUST** extract deterministic `L0` views over `L1` and surface `unprojected_fields` anomalies.

---

## 3. Core Envelope, Wire Framing & Replay Protection

Every cross-boundary `CoreEnvelope` **MUST** contain the 7 core fields (`causal_parent`, `capability`, `budget`, `effect`, `rails`, `provenance`, `profile`, `payload`) plus `id = content_hash(body)`. HTTP clients MUST verify the response signature when configured and require `reply.causal_parent == request.id`. HTTP senders SHOULD send full rails unless a cache is established with that specific peer. The reference HTTP transports send full rails on every request and reply.

1. **NDJSON & Bounded Compression:** Wire frames **MUST** cap raw and decompressed payloads (`MAX_FRAME_BYTES = 16 MiB`) using streaming bounded decompression to prevent OOM/zip bombs.
2. **Wire Authentication (`$sig` / `X-SXP-Signature`):** When a shared secret or verifier is configured, senders **MUST** compute HMAC-SHA256 over the full canonical envelope body (before `$rails_ref` elision) and receivers **MUST** verify the signature in constant time before trusting any field or populating `rails_cache`.
3. **Replay Protection (`ReplayGuard`):** Stateful receivers **MUST** track seen envelope `id`s within a bounded TTL window (`ttl_ms` / `max_entries`) and reject duplicates with `REPLAY_DETECTED`. A guard **MUST NOT** forget an `id` that is still inside its TTL. It drops expired IDs first, and if the window is still full of live IDs it **MUST** reject the new envelope with `REPLAY_CAPACITY_EXCEEDED` (HTTP 503 on the reference HTTP servers) and record nothing, because evicting a live ID would let a captured envelope be replayed. A duplicate is still reported as `REPLAY_DETECTED`, never as a capacity failure. The reference default is 65,536 live IDs. Either SDK can back the guard with a `StateStore` (Python `SQLiteStateStore`, TypeScript `FileStateStore`) so the window survives restarts and is shared between workers, and a bounded store follows the same rule.
4. **Freshness (`payload.iat_ms`):** A receiver configured with a freshness window `W` in milliseconds **MUST** reject with `STALE_ENVELOPE` any request whose `payload.iat_ms` is missing, is not a nonnegative safe integer, or is more than `W` from the receiver's clock in either direction. The check **MUST** run after the integrity and signature checks and before the replay guard records the ID, and the guard **MUST** remember IDs for at least `2W`. Together they bound replay: nothing outside the window is accepted and nothing inside it is accepted twice. A sender targeting such a receiver **MUST** set `payload.iat_ms` to its current time in milliseconds, and a retry **MUST** be a new envelope with a new `iat_ms`. Without a configured window the field is ignored. The `wire_freshness` vectors pin the boundaries.
5. **Receiver authorization:** The receiver **MUST** enforce the intersection of the received and local capabilities, with an additional receiver caller-clearance ceiling. This applies to allowed actions and scopes, maximum effect, expiry, taint, credential grants and clearance. A call with a restricted scope grant **MUST** supply `payload.scope`. The declared effect **MUST** match the registered target effect. Inbound arguments are untrusted and their effective authority is read-only, with no credentials. The receiver rejects previews and commits for effects above `read`. Receiver rails and resource budgets govern execution. HMAC authenticates the signer within its key's trust domain. Per-peer authority requires receiver-controlled grants.
6. **0-RTT Profile Negotiation:** Senders advertise `X-SXP-Profiles` (or `profile.supported`); receivers select the first locally supported candidate or fall back to `sxp:core/0.1`.
7. **Routing hints (`SXP-Target`, `SXP-Effect`):** A sender **MAY** add these headers so a gateway can route or meter without parsing the body. Each carries the envelope's target or effect in a header-safe form, and a value too long to be useful is omitted. The headers are outside the signature, so they are advisory. A receiver **MUST NOT** use them to authorize, route within itself or select behavior. A receiver that reads them **MUST** compare them with the authenticated envelope and reject a disagreement with `WIRE_HINT_MISMATCH`, after the signature and integrity checks, and before the freshness check and before the replay guard records the ID, so that editing a header cannot burn a valid ID. A missing hint is never an error.

---

## 4. Effect Classes, Preview Leases & Idempotency

Six ordered effect classes:

`read (0) < idempotent (1) < soft_hold (2) < best_effort_undo (3) < unverified_write (4) < irreversible (5)`

1. **CAS Preview Leases (`PreviewLease`):** Mutating calls with `preview=true` issue a `confirm_token` bound to `(action, args_hash, state_hash, subject, branch, expires_at_ms)`. Commit **MUST** reject expired leases, state/argument drift (`STATE_DRIFT`), subject/branch hijacking, unapproved `HUMAN_APPROVAL_REQUIRED` leases, and concurrent reuse (`inFlightLeases` / `consumed`). A lease checks the snapshot supplied by the target integration. The default snapshot covers only the arguments. An integration that needs atomic protection against remote state changes must use a conditional write at that target.
2. **First-Class Idempotency (`idempotency_key`):**
   - If `(authorization context, target, idempotency_key)` is currently in flight, the kernel **MUST** reject with `IDEMPOTENCY_IN_FLIGHT`.
   - If already committed with identical `content_hash(args)`, the kernel **MUST** return the prior result with `idempotent_replay=true` without re-executing or double-charging cumulative rails.
   - If reused with different `args`, the kernel **MUST** reject with `IDEMPOTENCY_CONFLICT`.
   - The reference SDKs reserve up to 4,096 keys (including in-flight calls) in memory. Completed entries expire five minutes after completion. A full window rejects new keys with `IDEMPOTENCY_CAPACITY`. In-flight entries remain reserved until the call finishes. Access checks also apply to a replay.
   - If the handler returned but its result could not be recorded or the REF expired or was purged, a repeat inside the window MUST fail with `IDEMPOTENCY_RESULT_UNAVAILABLE`. A handler exception or an elicitation releases the key. Retrying after expiry, restart, or on a different worker can execute again. Integrations that need durable deduplication MUST bind the key to the effect at the target.
3. **LIFO Rollback:** Compensating handlers registered via `undo_factory` **MUST** execute in reverse commit order (`rollback_all_lifo`).
4. **Pending references (`long_running` / `longRunning`):** Only a `read` or `idempotent` target can be declared long running; registering any other effect **MUST** fail. A direct call on the local branch to such a target returns `REF#N` at once and runs in the background. A background worker **MUST NOT** touch kernel state: it produces an outcome, and the owner applies it through the same admission, taint, policy, spend and audit path as a synchronous call, when it pulls the handle. A handle with no result yet **MUST** refuse a content read with `REF_PENDING`. Its status view **MUST** need clearance for the handle's policy and carry only a status, a numeric progress between 0 and 1 and, after a failure, a code, never tool output or free text. Calls that no local owner can settle (internal calls, and inbound dispatch over the native wire or MCP) **MUST** fail with `PENDING_UNSUPPORTED`, and a full table of running calls with `PENDING_CAPACITY`, in both cases before anything is reserved. A background call cannot ask the user, so a request for elicitation fails with `ELICITATION_UNSUPPORTED`. Cancelling a handle, or tearing down its subject and branch, stops it and keeps its spend reservation, because the target may already have acted. Teardown **MUST** cancel only the pending calls of the subject and branch it is tearing down.

---

### Service lifetime and errors

An implicit kernel budget applies to local work for the lifetime of the kernel. Each inbound native, MCP or A2A tool dispatch receives a fresh default budget. An explicitly configured budget is session-wide, including idle time. Budget checks govern admission. Hosts provide execution timeouts and cancellation for their tool handlers.

The SDKs admit up to 4,096 outstanding preview leases. A consumed token is removed. Expired leases may be reclaimed on demand. If all slots are live the next preview fails with `LEASE_CAPACITY`. A2A retains a configurable number of tasks (default 4,096) and up to four times as many message IDs. It expires non-working tasks after a configurable interval since their last update (default one hour). At capacity it rejects new work before execution. Duplicate messages share the lifetime of the corresponding task.

For native HTTP, the v1 reference handlers return an error object of the form `{"error":{"code":"REPLAY_DETECTED"}}`. Portable codes include `INVALID_FRAME`, `FRAME_TOO_LARGE`, `INVALID_ENVELOPE_SIGNATURE`, `REPLAY_DETECTED`, `STALE_ENVELOPE`, `INVARIANT_DOMINANCE_VIOLATION`, `CAPABILITY_ESCALATION`, `PRIVACY_VIOLATION`, `UNKNOWN_TARGET` and the idempotency codes above. `FRAME_TOO_LARGE` uses HTTP status 413 and every other wire error uses 400. Both SDKs raise wire failures as `SXPError` with a `code`. The Python `WireError` is also a `ValueError`, so 1.0 callers keep working. A client talking to 0.7 must also accept an HTTP error with a plain-text body. Callers should treat unknown error codes as failures.

---

## 5. Orthogonal Security: Integrity + Confidentiality + Hard Rails

### 5.1 Integrity (`TaintLevel`, `Capability`, `CredentialVault`)
- `taint` ordering: `instruction < trusted_data < untrusted_data`.
- `Capability.attenuate()` **MUST** strictly narrow or preserve `allowed_actions`, `allowed_scopes`, `max_effect`, `expires_at_ms`, `credential_scopes`, and `clearance`, and **MUST NOT** downgrade `taint` or forge `credential_ref`.
- Reading `untrusted_data` monotonically taints the active branch, caps `max_effect` at `read`, and strips `credential_ref` + `credential_scopes`.
- `CredentialVault` resolves secrets strictly at the transport edge and **MUST** scrub reflected secrets (`[REDACTED_SECRET]`) from both returned results and thrown exception messages.
- A host **MAY** give the vault a `token_provider(subject, target, scopes)` to fetch or refresh a token at call time. The provider is consulted only after the taint, `credential_ref` and capability-scope gates, so it supplies token material and **MUST NOT** be able to widen the capability. Text a provider raises **MUST** be discarded. A provider that returns nothing, or fails, **MUST** surface as `AUTH_REQUIRED`. A provider that signals insufficient scope **MUST** surface as `INSUFFICIENT_SCOPE`. Both carry the scopes to request and the target, never the token, and survive call-scoped scrubbing, so a host can run its own consent flow and retry.

### 5.2 Confidentiality (`DataPolicy`, `Clearance`)
- Classifications: `public (0) < internal (1) < confidential (2) < restricted (3)`.
- Reading or merging data raises the branch watermark monotonically (`merge_watermark`); the receiver must cover the union of all source residencies. Multiple regions retain a legacy `conflict:...` marker alongside the explicit region set. Disjoint purposes block egress.
- For a default SDK kernel, the initial capability is read-only and its clearance is internal. The default rails require preview before a write and human approval for an irreversible action.
- Both outbound sinks (`sink_clearance`) and the LLM context projection (`substrate_clearance`) **MUST** gate access pre-flight.
- Storage **MUST** recursively replace values at declared `pii_fields` keys with `[PII_REDACTED]` before retention or projection.
- `ephemeral=true` handles **MUST** stay RAM-only and `purge()` **MUST** remove all blob, handle, and L1 cache references.

### 5.3 Hard Rails Anti-Evasion & Concurrency
- **`max_numeric_arg`:** Evaluators **MUST** recursively inspect nested dicts/lists, normalize field keys via `NFKC` + lowercase, reject booleans, non-finite floats (`NaN`, `Inf`), and disallowed negatives, coerce formatted numeric strings (`"$99,999"`), and enforce cumulative totals across calls, internal child agents, and System 2 escalations.
- **Async Reservation:** Spend rails apply to mutating effects by default. Kernels **MUST** atomically reserve cumulative rail increments **before** awaiting async tool handlers, preventing concurrent double-spend races. A reservation is refunded only on proof that the call did not commit: `ElicitationNeeded`, or a handler that raises `NotCommittedError`. Any other failure of a call with a reservation has an indeterminate outcome. The kernel **MUST** keep the reservation counted, **MUST** raise `OutcomeUncertainError` (`OUTCOME_UNCERTAIN`) carrying a receipt, and **MUST** confirm or release it only through `reconcile_spend` / `reconcileSpend` with the host's finding, once per receipt. A kernel whose receipts live in a durable store **SHOULD** list the open ones from that store, so that a host that lost every receipt id can still find them after a restart (the durable reference stores are Python’s `SQLiteStateStore` and TypeScript’s `FileStateStore`). A kernel **MUST** bound its unreconciled outcomes and refuse further spending calls with `UNCERTAIN_CAPACITY` at the bound (the reference SDKs use 4,096). An error from a call that held a credential **MUST NOT** carry text or a cause from the tool. A bridge **MUST NOT** declare non-commit for a failure of an upstream it cannot vouch for. `call` and `acall` **MUST** behave identically. Successful compensation refunds its reservation. An irreversible action that has already returned retains its charge.
- **`deny_domains`:** Evaluators **MUST** iteratively URL-decode (`unquote` / `decodeURIComponent`), apply `NFKC` normalization, strip ASCII control/whitespace (`[\x00-\x1f\x7f]`) and zero-width characters (`\u200b-\u200f\u202a-\u202e\ufeff`), normalize internationalized hostnames, and compare complete domain labels case-insensitively. A denied name covers that name and its subdomains.

### 5.4 Unified Deterministic Boundary `Reducer`
- `.extract(raw, fn)`: strict `FieldRule` (`bool`, `int`, `float`, `enum`, `regex`) primitive sanitization; rejects unexpected or missing fields.
- `.extract_spans(text, fn)`: verifies every extracted field against verbatim `text[start:end]` offsets (`SPAN_OUT_OF_BOUNDS`, `SPAN_GROUNDING_MISMATCH`).
- `.redact(raw, policy)`: drops `pii_fields` / `drop_fields`, masks `mask_fields`, and scrubs regex PII patterns.
- `.attest(raw, predicate_name, fn)`: emits zero-exposure boolean predicate attestation bound to `commitment_hash`.
- **Portable `ResultProjection` & Cross-Context Handoffs:** Compiled version-1 policies validated against [result-projection.schema.json](schema/result-projection.schema.json) allowlist required typed fields (`bool`, bounded `int`, `enum`, bounded ASCII `identifier`) over optional `source` keys on read-only tools before storage, rejecting malformed or incomplete outputs with `RESULT_PROJECTION_REJECTED` without echoing values. Tools may set `preview_requires_effect` / `previewRequiresEffect` when even preview snapshots need full effect authority. `project_handoff` / `projectHandoff` projects one policy-bearing reference into a receiving kernel while preserving source policy, provenance, and expiry, enforcing receiver clearance pre-flight, and recording `handoff.project` / `handoff.receive` / `handoff.blocked` audit events.

The runtime preserves source taint on projected reads by default. Only the host can opt into declassification of validated fields. A host may also enable human-ratified egress on a tainted branch. The grant applies to one approved lease within the original capability. The branch stays tainted. Branch switching is a host operation and requires a matching model context.

Local short handles identify individual puts. Both SDKs retain up to 256 aliases per identical policy-addressed record. Eviction or purge removes all aliases for the record. Applications storing references beyond the current interaction should retain the full reference ID.

### 5.5 Local SDK behavior in runtime v1.2.1

- Unified projection mounts typed function schemas under the configured UTF-8 byte budget (`schema_budget_bytes` / `schemaBudgetBytes`, default 4,096 bytes). Search via inspect returns authorized signatures under the catalog budget. Generic call dispatch remains available for overflow. Hosts retain the exported function list for each model context. Cache reuse depends on the provider.
- Tool metadata defaults to the output policy. A separate metadata policy can authorize disclosure of the name, description, effect and input schema. The current capability must sanction the action and its output policy. The model's clearance independently governs result disclosure. Every model frame has `ref`, `value`, `truncated`, and `redacted` fields. A restricted frame exposes its local reference and redaction indicator. Explicit inspection is subject to model clearance.
- `auto_preview_on_gate` / `autoPreviewOnGate` defaults on for unified model dispatch and checks the current or ratifiable capability before producing a preview. The host can approve, reject, or resume the resulting local lease. Continuation arguments are held in memory for the lease lifetime. Ephemeral leases use only in-memory coordination.
- Host reference routing accepts an exact `$REF#N` or `$REF#N.field` pointer for a single named input. It requires the source policy to permit the configured sink, adopts the source watermark and taint, and uses the normal guarded executor. This is a local SDK operation. Inbound native wire calls accept read effects only.
- Host compensation of an individual temporary hold is scoped to the current subject and branch. A completion receipt follows successful release and refund. Host teardown rolls back temporary holds for the current subject and branch in reverse order. The host may explicitly request a wider teardown. Model substrate switching requires the new clearance to permit the active watermark and must occur between calls with the corresponding host-managed model context.

### 5.6 Trust Domains & Tenant Isolation
- An `AgentKernel` together with its `StateStore` is one trust domain. Taint, the spend ledger, held-outcome receipts, handles, the audit log and replay memory are shared by every caller of that kernel, and clearance labels are not a boundary between mutually private tenants.
- This is intentional. The reference SDKs have no runtime dependencies, so they ship no tenant-aware storage or authentication, and a host that serves mutually private tenants **MUST** run a separate kernel and store for each. A multi-user host **SHOULD** bind `caller_id` / `callerId` from authenticated transport identity. The MCP guard proxy is one trust domain.

---

## 6. Tamper-Evident Audit Chain

Kernels maintain a sequential hash-chained ledger (`export_audit_log()`, `verify_audit_chain()`):
- Genesis `prev_hash = "sha256:" + "0"*64`.
- Each entry computes `entry_hash = content_hash(entry_without_entry_hash)` and chains `next.prev_hash = prev.entry_hash`.
- Preview and commit entries bind `args_hash`. Commit entries bind the policy-addressed result REF.
- Optional `on_event` hooks receive live audit entries without allowing observer failures to disrupt execution.
- Optional checkpoints: a kernel configured with `on_checkpoint` / `onCheckpoint` **MUST** call it with `(root_hash, seq)`, the `entry_hash` and `seq` of the latest entry, every `checkpoint_every` / `checkpointEvery` entries and on demand through `checkpoint()`. `root_hash` is the head of the chain, not a Merkle root. A sink failure **MUST NOT** disrupt execution and **MUST** be counted (`audit_checkpoint_failures` / `auditCheckpointFailures`). Only an explicit `checkpoint()` may raise it.
- `verify_audit_chain(entries, checkpoints)` / `verifyAuditChain` **MUST** fail when an anchor's entry is missing or has a different hash, or when the log ends before an anchor. It **MUST** also fail, by default, when an anchor is older than the oldest retained entry: a log that rolled over and a log whose head was deleted look the same, and an attacker would choose the second while hiding behind the anchors that predate what remains. An operator who knows the log is a ring buffer **MAY** opt in (`allow_truncated=True` / `allowTruncated: true`). The result **MUST** then report that those anchors were not checked (`ok_truncated`, `anchors_unverifiable`), **MUST NOT** weaken any check inside the retained window, and **MUST** say so when no anchor authenticated the log. A report form (`verify_audit_chain_report` / `verifyAuditChainReport`) **SHOULD** return a machine-readable reason, and the boolean form **MUST** equal its `ok`. A chain checked without anchors proves consistency, not authenticity.

---

## 7. Reference Bridge Coverage

- **MCP (`2026-07-28` and legacy `2025-06-18`):**
  - July requests use per-request metadata, `server/discover`, and bounded frames. The host supplies the authenticated caller ID. Form responses resume the same caller, tool, and argument set. Hosts grant human approval through the local kernel API.
  - `connect_mcp_config()` imports `.mcp.json` / `.cursor/mcp.json` / `claude_desktop_config.json` with `${VAR:-default}` expansion.
  - `map_mcp_annotations_to_effect` / `mapMcpAnnotationsToEffect` maps `ToolAnnotations` deterministically: `readOnlyHint: true -> read`, `destructiveHint: true -> irreversible`, `idempotentHint: true -> idempotent`, `readOnlyHint: false -> unverified_write`. The mapping describes what a server claims. Whether a bridge acts on a claim is decided by the imported-server rule below.
  - Inbound JSON-RPC enforces pre-execution `caller_clearance`, isolates each inbound call in its own branch, defaults to untrusted input, handles notifications (`notifications/*` / omitted `id`) with no response frame, and offers a 2-tool `progressive_facade` (`sxp_inspect`, `sxp_call`).
  - Trusted host integrations can opt in to sending inputs to effectful tools. Capability limits and preview leases still apply.
  - Tools with missing effect annotations default to `unverified_write`. Operators can allowlist specific legacy read-only tools, while explicit write hints retain their effect. Servers configured with `sxp.resultProjections` validate read-only tool outputs against compiled `ResultProjection` policies before storage and surface projected values on bounded replies.
  - Python stdio and HTTP clients initialize the session and track the negotiated version. Streamable HTTP supports session IDs and SSE replies.
  - Imported servers are untrusted text. A bridge **MUST** flatten each tool and resource description, title, MIME type and schema prose to one bounded line, and **MUST NOT** import a tool name or resource URI that is empty, longer than 256 characters, or contains a line break or control character. Refusals are listed, not silently dropped. A server does not set its own effect class. A bridge **MUST** default an imported tool to `unverified_write` (`trust_upstream_annotations=False` / `trustUpstreamAnnotations: false`) and **MUST NOT** lower it because of a server's `readOnlyHint` or `idempotentHint`, unless the operator pins the effect (`sxp.readOnlyTools`, `sxp.toolEffects`) or explicitly opts in to trusting that server. A server's claims **MUST** still be able to raise a tool, even above a pin: `destructiveHint: true` is `irreversible`, `readOnlyHint: false` is at least `unverified_write`, and a higher `_meta["io.sxp/effect"]` wins. An unknown effect name, or an empty tool name, in an effect map **MUST** be an error and not a silent default.
  - Inbound `resources/read` of an upstream resource stores the contents as an untrusted, read-only `REF#` under the caller's clearance, checked before the upstream is read. `resources/list` offers the stored handles as `sxp://ref/…`.
  - A connector catalog snapshot names every action and resource of its app, so an inbound bridge **MUST NOT** show it, by `resources/list`, `resources/read`, `sxp_inspect` or the facade's app line, to a caller who is not cleared for all of them. A refusal **MUST NOT** describe the catalog. The same rule **MUST** hold for every other surface that lists targets: the model-facing `inspect` of the catalog, the immutable prefix and flat export in every mode, the A2A agent card, and the unknown-target and unknown-resource errors, which **MUST NOT** list names. One rule decides it: the caller is cleared for a target's output policy, and whoever reads the metadata (the model behind its `substrate_clearance`, otherwise the caller) is cleared for its `metadata_policy`, which defaults to the output policy. The stored catalog and its content-addressed id **MUST NOT** change; filtering happens on read.
  - A kernel configured with `catalog_ttl_ms` (TypeScript `catalogTtlMs`, an integer from 0 to 86,400,000) adds an advisory `ttl_ms` to catalog snapshots and `ttlMs` with `cacheScope: "private"` to `tools/list`, `resources/list`, `prompts/list` and `server/discover` replies. It **MUST NOT** appear in the immutable prefix or apply to resource contents. Unset, no hint is sent.
  - A connector **MAY** offer `taint_on_catalog_read` / `taintOnCatalogRead`, off by default. When set, the catalog snapshot is stored as `untrusted_data`, so inspecting it taints the branch and a later write is refused. It does not cover descriptions already mounted into tool schemas, and it has no effect where each call runs in a discarded branch, as in the MCP guard proxy.
- **MCP guard proxy (`McpGuardProxy`, `createMcpGuardHandler`, `sxp proxy`):** MCP in, a kernel with its rails, MCP out, over stdio (Python) or Streamable HTTP. It composes the MCP connector and the inbound handler and adds no new authority. Callers are untrusted and read-only unless the operator sets `trusted_input`, which keeps preview-for-writes, human approval and spend rails. Neither mode tracks taint from one call to the next, because each call runs in a discarded branch: the read-only default is what protects a session, and `trusted_input` means the operator vouches that the client is not steered by untrusted content. A host that needs an earlier untrusted read to refuse a later write **MUST** embed the kernel and keep the session on one branch. The HTTP endpoint **MUST** be `POST`-only, **MUST** require a bearer token unless the operator explicitly opts out (loopback is not a credential), **MUST** check `Host` and `Origin`, and **MUST** bound request size, request time and reply size. A request whose MCP routing headers disagree with its body is refused. One proxy is one security domain. Closing it tears down its kernel and its upstream children and **MUST NOT** wait indefinitely on a hung upstream. The proxy is not a root export.
- **Host Tool Adapter (`ToolHostAdapter`):** Optional `sxp.bridges` / `scoped-execution-protocol/bridges` wrapper attaching local and MCP connectors to an `AgentKernel`, routing reads and `approval_required` writes under each connector's declared effects and projections, and ingesting external provider results as ephemeral `untrusted_data`.
- **A2A JSON-RPC:** Agent cards plus blocking send, get, cancel, and elicitation. Supports A2A 1.0 `SendMessage` and 0.3.0 `message/send`. Standard messages automatically preview authorized writes on trusted-input bridges. An accepted message ID can replay the current task for identical content. The reference bridge supports text and object-valued data parts. The host handles HTTP, authenticates callers, and issues human approvals.
- **AG-UI:** Emits run start, correlated tool start/arguments/end/result, state deltas, run completion with interrupt outcomes, and run errors. Interrupt metadata can include SXP `ConfirmCard` or `ElicitForm` objects.
- **OpenAPI / REST & LLM Providers:** `wrap_openapi_spec()`, `wrap_http_endpoint()`, and `export_tools_{openai,anthropic,gemini}`. HTTP verbs map to effects: `GET`, `HEAD` and `OPTIONS` to `read`, `PUT` to `idempotent`, `DELETE` to `irreversible`, and every other verb to `unverified_write`.

See [envelope.schema.json](schema/envelope.schema.json), [result-projection.schema.json](schema/result-projection.schema.json), [conformance/vectors.json](../conformance/vectors.json), and [conformance/result-projection.json](../conformance/result-projection.json) for normative schemas and cross-language test vectors.
