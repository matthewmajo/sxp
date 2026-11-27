# SXP (Scoped Execution Protocol) Specification — Draft v0.5

**Author:** Matthew Major
**License:** MIT (`SXP Contributors`)

## 1. Thin-Waist Architecture

SXP is a minimal, zero-dependency execution protocol unifying **Agent-to-App** (MCP superset), **Agent-to-Agent** (A2A bridge), and **Agent-to-UI** (AG-UI/A2UI) systems around three primitives:

1. **Content-Addressed Handle Store (`REF`):** Single-pass SHA-256 content addressing with deterministic `L0` summaries, lazy `L1` views (plus key slicing), chunked `L2` raw reads, synced LRU eviction, per-`REF` privacy ACLs, `ephemeral` RAM-only isolation, and right-to-erasure `purge()`.
2. **Guarded Call Boundary (`Call` / `acall`):** Enforces the 7-field Core Envelope (`causal_parent`, `capability`, `budget`, `effect`, `rails`, `provenance`, `profile` + `payload`) with Trust-Boundary Elision in-process and standard `NDJSON` (+ optional `zlib` compression & `rails_hash` elision) across network boundaries.
3. **3-Mode Prefix-Cache-Safe Cognitive Projection:**
   - `standard`: Frontier/unseen models (3 progressive meta-tools `inspect`, `call`, `branch`, cached 4-line orientation header, `L0` app catalogs).
   - `compact`: Token-minimized frontier/trained models (zero orientation header, terse tags).
   - `flat`: Small (1B–8B) & System 1 models (zero-hop top-K flat tool routing, `512 B` safe auto-inlining, atomic bounded `SOFT_HOLD` auto-commit, zero-copy `spawn_system2_escalation()`).

## 2. Effect Classes & Side-Effect Safety

Six ordered effect classes: `read < idempotent < soft_hold < best_effort_undo < unverified_write < irreversible`.
- Mutating calls support CAS state-hashed `PreviewLease` (`preview=true` → `confirm_token`) to prevent TOCTOU drift, optional `pause_for_human` approval gates, and LIFO compensating rollbacks.

## 3. Orthogonal Security: Integrity + Confidentiality

- **Integrity (`TaintLevel` + `Capability` + `HardRail` + `CredentialVault`):** Capabilities attenuate monotonically across delegation hops. Reading `untrusted_data` monotonically taints the branch, sheds write/egress privileges, and strips `credential_ref`. Raw OAuth tokens/API keys resolve strictly at the transport edge.
- **Confidentiality (`DataPolicy` + `Clearance`):** Every `REF` carries `classification` (`public < internal < confidential < restricted`), optional `residency`, `allowed_purposes`, `ephemeral`, `ttl_ms`, and `pii_fields`. Reading sensitive data monotonically raises the branch watermark; outbound sinks and the LLM substrate (`substrate_clearance`) are gated pre-flight.
- **Unified Deterministic Boundary `Reducer`:** Provides schema-validated `.extract()`, System 1 verbatim span-grounded `.extract_spans()`, PII scrubbing `.redact()`, and zero-exposure boolean `.attest()`.

## 4. Bidirectional Protocol Compatibility (`sxp.bridges`)

- **MCP (`sxp.bridges.mcp`):** `connect_mcp_config()` imports `.mcp.json` / `.cursor/mcp.json` / `claude_desktop_config.json` (10 SaaS servers → 10 compact `L0` lines); `handle_inbound_mcp_jsonrpc()` & `serve_mcp_stdio()` expose SXP to Cursor, VS Code, and Claude Desktop (including a self-describing 2-tool `progressive_facade`).
- **A2A (`sxp.bridges.a2a`):** `wrap_a2a_peer()` (outbound) + `A2ABridge` (inbound Agent Card, isolated untrusted branch per task, `input-required` ↔ `elicit`/`pause_for_human`, `tasks/cancel` → `abort` + LIFO rollback, SSE streaming).
- **AG-UI & A2UI (`sxp.bridges.agui`):** Typed frontend SSE events + declarative `ConfirmCard` / `ElicitForm`.
- **OpenAPI / REST & LLM Providers (`sxp.bridges.http`, `sxp.bridges.providers`):** `wrap_openapi_spec()`, `wrap_http_endpoint()`, `export_tools_openai()`, `export_tools_anthropic()`, `export_tools_gemini()`.

See `spec/schema/envelope.schema.json` and `conformance/vectors.json` for wire definitions and cross-language conformance vectors.
