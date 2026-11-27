# SXP (Scoped Execution Protocol) Specification — v0.6

**Author:** Matthew Major  
**License:** MIT (`SXP Contributors`)  
**Status:** Normative Reference Specification (`v0.6.0`)

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** in this document are to be interpreted as normative requirements.

---

## 1. Thin-Waist Architecture & Hourglass Rule

SXP is a zero-dependency execution protocol unifying **Agent-to-App** (MCP superset), **Agent-to-Agent** (A2A), and **Agent-to-UI** (AG-UI / A2UI) boundaries around three primitives:

1. **Content-Addressed Handle Store (`REF`):** Single-pass SHA-256 content addressing with deterministic receiver-side `L0` summaries, lazy `L1` views (plus key slicing), chunked `L2` raw reads, synced LRU eviction, per-`REF` confidentiality ACLs, `ephemeral` RAM-only isolation, and right-to-erasure `purge()`.
2. **Guarded Call Boundary (`call` / `acall` / `handle_envelope`):** Enforces the 7-field Core Envelope (`causal_parent`, `capability`, `budget`, `effect`, `rails`, `provenance`, `profile` + `payload`) with Trust-Boundary Elision in-process and authenticated `NDJSON` (+ bounded `deflate`/`zlib` compression, `$rails_ref` elision, `$sig` HMAC-SHA256 authentication, and `ReplayGuard`) across network boundaries.
3. **3-Mode Prefix-Cache-Safe Cognitive Projection:**
   - `standard`: Frontier/unseen models (3 progressive meta-tools `inspect`, `call`, `branch`, cached 4-line orientation header, `L0` app catalogs).
   - `compact`: Token-minimized frontier/trained models (zero orientation header, terse tags).
   - `flat`: Small (1B–8B) & System 1 models (zero-hop top-K flat tool routing, `512 B` safe auto-inlining, atomic bounded `SOFT_HOLD` auto-commit, zero-copy `spawn_system2_escalation()`).

**Hourglass Rule:**
- Domain extensions **MUST** live in pluggable profiles (`profile.active`, `profile.supported`), never as Core Envelope bloat.
- Profiles **MUST NOT** weaken or override Core Envelope invariants (**Invariant Dominance**: keys such as `bypass_rails`, `override_taint`, `clear_taint`, `disable_budget`, `downgrade_effect` **MUST** be rejected pre-flight).

---

## 2. Canonical JSON & Content Addressing

1. Canonical JSON **MUST** serialize objects with UTF-8 lexicographically sorted keys and no insignificant whitespace (`,`, `:` separators), preserving non-ASCII characters unescaped where UTF-8 valid.
2. Non-finite IEEE-754 floats (`NaN`, `Infinity`, `-Infinity`) **MUST** be rejected.
3. Content hashes **MUST** be `sha256:<lowercase-64-hex>` over the UTF-8 canonical JSON bytes.
4. Untrusted `sender_l0_hint` summaries **MUST** be ignored when `taint == "untrusted_data"`; receivers **MUST** extract deterministic `L0` views over `L1` and surface `unprojected_fields` anomalies.

---

## 3. Core Envelope, Wire Framing & Replay Protection

Every cross-boundary `CoreEnvelope` **MUST** contain the 7 core fields (`causal_parent`, `capability`, `budget`, `effect`, `rails`, `provenance`, `profile`, `payload`) plus `id = content_hash(body)`.

1. **NDJSON & Bounded Compression:** Wire frames **MUST** cap raw and decompressed payloads (`MAX_FRAME_BYTES = 16 MiB`) using streaming bounded decompression to prevent OOM/zip bombs.
2. **Wire Authentication (`$sig` / `X-SXP-Signature`):** When a shared secret or verifier is configured, senders **MUST** compute HMAC-SHA256 over the full canonical envelope body (before `$rails_ref` elision) and receivers **MUST** verify the signature in constant time before trusting any field or populating `rails_cache`.
3. **Replay Protection (`ReplayGuard`):** Stateful receivers **MUST** track seen envelope `id`s within a bounded TTL window (`ttl_ms` / `max_entries`) and reject duplicates with `REPLAY_DETECTED`.
4. **0-RTT Profile Negotiation:** Senders advertise `X-SXP-Profiles` (or `profile.supported`); receivers select the first locally supported candidate or fall back to `sxp:core/0.1`.

---

## 4. Effect Classes, Preview Leases & Idempotency

Six ordered effect classes:

`read (0) < idempotent (1) < soft_hold (2) < best_effort_undo (3) < unverified_write (4) < irreversible (5)`

1. **CAS Preview Leases (`PreviewLease`):** Mutating calls with `preview=true` issue a `confirm_token` bound to `(action, args_hash, state_hash, subject, branch, expires_at_ms)`. Commit **MUST** reject expired leases, state/argument drift (`STATE_DRIFT`), subject/branch hijacking, unapproved `HUMAN_APPROVAL_REQUIRED` leases, and concurrent reuse (`inFlightLeases` / `consumed`).
2. **First-Class Idempotency (`idempotency_key`):**
   - If `(target, idempotency_key)` is currently in flight, the kernel **MUST** reject with `IDEMPOTENCY_IN_FLIGHT`.
   - If already committed with identical `content_hash(args)`, the kernel **MUST** return the prior result with `idempotent_replay=true` without re-executing or double-charging cumulative rails.
   - If reused with different `args`, the kernel **MUST** reject with `IDEMPOTENCY_CONFLICT`.
3. **LIFO Rollback:** Compensating handlers registered via `undo_factory` **MUST** execute in reverse commit order (`rollback_all_lifo`).

---

## 5. Orthogonal Security: Integrity + Confidentiality + Hard Rails

### 5.1 Integrity (`TaintLevel`, `Capability`, `CredentialVault`)
- `taint` ordering: `instruction < trusted_data < untrusted_data`.
- `Capability.attenuate()` **MUST** strictly narrow or preserve `allowed_actions`, `allowed_scopes`, `max_effect`, `expires_at_ms`, `credential_scopes`, and `clearance`, and **MUST NOT** downgrade `taint` or forge `credential_ref`.
- Reading `untrusted_data` monotonically taints the active branch, caps `max_effect <= soft_hold`, and strips `credential_ref` + `credential_scopes`.
- `CredentialVault` resolves secrets strictly at the transport edge and **MUST** scrub reflected secrets (`[REDACTED_SECRET]`) from both returned results and thrown exception messages.

### 5.2 Confidentiality (`DataPolicy`, `Clearance`)
- Classifications: `public (0) < internal (1) < confidential (2) < restricted (3)`.
- Reading or merging data raises the branch watermark monotonically (`merge_watermark`); conflicting residencies or disjoint `allowed_purposes` produce fail-closed conflict markers (`conflict:...`, `__purpose_conflict__`).
- Both outbound sinks (`sink_clearance`) and the LLM context projection (`substrate_clearance`) **MUST** gate access pre-flight.
- `ephemeral=true` handles **MUST** stay RAM-only and `purge()` **MUST** remove all blob, handle, and L1 cache references.

### 5.3 Hard Rails Anti-Evasion & Concurrency
- **`max_numeric_arg`:** Evaluators **MUST** recursively inspect nested dicts/lists, normalize field keys via `NFKC` + lowercase, reject booleans, non-finite floats (`NaN`, `Inf`), and disallowed negatives, coerce formatted numeric strings (`"$99,999"`), and enforce cumulative totals across calls, internal child agents, and System 2 escalations.
- **Async Reservation:** Kernels **MUST** optimistically reserve cumulative rail increments **before** awaiting async tool handlers and refund them on `ElicitationNeeded` or exception, preventing concurrent double-spend races.
- **`deny_domains`:** Evaluators **MUST** iteratively URL-decode (`unquote` / `decodeURIComponent`), apply `NFKC` normalization, strip ASCII control/whitespace (`[\x00-\x1f\x7f]`) and zero-width characters (`\u200b-\u200f\u202a-\u202e\ufeff`), decode `xn--` IDNA labels, and match case-insensitively.

### 5.4 Unified Deterministic Boundary `Reducer`
- `.extract(raw, fn)`: strict `FieldRule` (`bool`, `int`, `float`, `enum`, `regex`) primitive sanitization; rejects unexpected or missing fields.
- `.extract_spans(text, fn)`: verifies every extracted field against verbatim `text[start:end]` offsets (`SPAN_OUT_OF_BOUNDS`, `SPAN_GROUNDING_MISMATCH`).
- `.redact(raw, policy)`: drops `pii_fields` / `drop_fields`, masks `mask_fields`, and scrubs regex PII patterns.
- `.attest(raw, predicate_name, fn)`: emits zero-exposure boolean predicate attestation bound to `commitment_hash`.

---

## 6. Tamper-Evident Audit Chain

Kernels maintain a sequential hash-chained ledger (`export_audit_log()`, `verify_audit_chain()`):
- Genesis `prev_hash = "sha256:" + "0"*64`.
- Each entry computes `entry_hash = content_hash(entry_without_entry_hash)` and chains `next.prev_hash = prev.entry_hash`.
- Optional `on_event` hooks receive live audit entries without allowing observer failures to disrupt execution.

---

## 7. Bidirectional Protocol Bridges

- **MCP (`2025-06-18`):**
  - `connect_mcp_config()` imports `.mcp.json` / `.cursor/mcp.json` / `claude_desktop_config.json` with `${VAR:-default}` expansion.
  - `ToolAnnotations` map deterministically: `readOnlyHint: true -> read`, `destructiveHint: true -> irreversible`, `idempotentHint: true -> idempotent`, `readOnlyHint: false -> unverified_write`.
  - Inbound JSON-RPC enforces pre-execution `caller_clearance`, isolates execution in an untrusted branch, handles notifications (`notifications/*` / omitted `id`) with no response frame, and offers a 2-tool `progressive_facade` (`sxp_inspect`, `sxp_call`).
  - `McpStdioClient` sends `notifications/initialized` and skips unsolicited server notifications; `McpHttpClient` tracks `Mcp-Session-Id` and parses `text/event-stream` SSE responses.
- **A2A (`1.0`):** `wrap_a2a_peer()` + `A2ABridge` (clearance-filtered Agent Card, isolated untrusted branch per task, duplicate task ID protection, `input-required` ↔ elicitation/approval, `tasks/cancel` → LIFO rollback, SSE streaming).
- **AG-UI & A2UI:** `AGUIBridge` emits typed SSE events (`RUN_STARTED`, `TOOL_CALL_START`, `INTERRUPT`, `TOOL_CALL_RESULT`, `STATE_DELTA`, `RUN_FINISHED`, `RUN_ERROR`) with clearance redaction and declarative `ConfirmCard` / `ElicitForm`.
- **OpenAPI / REST & LLM Providers:** `wrap_openapi_spec()`, `wrap_http_endpoint()`, and `export_tools_{openai,anthropic,gemini}`.

See [envelope.schema.json](schema/envelope.schema.json) and [conformance/vectors.json](../conformance/vectors.json) for normative schemas and cross-language test vectors.
