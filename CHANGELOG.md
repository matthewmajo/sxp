# Changelog

## Unreleased

These changes sit on top of 1.2.1. Versions are not bumped yet, and this section is the release notes for the next 1.x release.

### Behavior changes to read before upgrading

- **REST `DELETE` is now `irreversible`.** `wrap_http_endpoint` / `wrapHttpEndpoint` and `wrap_openapi_spec` / `wrapOpenApiSpec` used to class `DELETE` as `unverified_write`, the same as `POST`. An agent whose capability tops out at `unverified_write` now gets `CAPABILITY_ESCALATION` for a `DELETE` tool. Where deleting is intended, grant `max_effect="irreversible"`. The default rails then also require human approval for it. Kernels on the default read-only capability are unaffected. The other verbs keep their mapping: `GET`, `HEAD` and `OPTIONS` are `read`, `PUT` is `idempotent`, and everything else is `unverified_write`.
- **TypeScript profile overrides now use the Python error code.** A profile payload that tries to override a core invariant is rejected with `INVARIANT_DOMINANCE_VIOLATION`. TypeScript used to emit `INVARIANT_VIOLATION`, so code that matched on the old value must be updated.
- **TypeScript frame errors are coded.** `decodeNdjsonFrame` and `handleEnvelope` throw `SXPError` with `INVALID_FRAME` or `FRAME_TOO_LARGE` instead of a plain `Error`. An oversized frame passed to either now reports `FRAME_TOO_LARGE` instead of an uncoded error. The fetch handler already answered 413 for oversized bodies. `SXPError` extends `Error`, so existing `catch` blocks keep working.
- **Upstream text is flattened to one line in the immutable prefix.** Rail descriptions, tool names, tool descriptions and catalog summaries can no longer open their own line or section there. That includes the unified-mode catalog signatures, where a tool name containing a line break could otherwise forge a header line. Ordinary text is unchanged byte for byte, so prefix caches and token counts are unaffected. Text that contained line breaks or control characters now appears on a single line.

### Added

- **Opt-in request freshness.** Set `freshness_window_ms` on `SXPHttpServer` or `handle_envelope` (TypeScript: `freshnessWindowMs` on `createSxpFetchHandler` or `handleEnvelope`). The receiver then rejects, with `STALE_ENVELOPE`, any request whose `payload.iat_ms` is missing or further than the window from its clock. Senders add `payload.iat_ms` (milliseconds since the epoch) and send a new envelope with a new `iat_ms` for each retry. The replay guard must remember IDs for at least twice the window. `SXPHttpServer` and `createSxpFetchHandler` enforce that, and size their default guard to match. Callers of `handle_envelope` directly must size their own guard. The field lives in `payload`, so the 7-field core envelope is unchanged. Freshness is off by default to keep 1.x callers working. `check_freshness` / `checkFreshness` and the shared `wire_freshness` conformance vectors pin the boundaries.
- **Durable replay memory (Python).** `ReplayGuard(state_store=...)` accepts any `StateStore`, for example `SQLiteStateStore`, so the replay window survives restarts and is shared between workers. The TypeScript guard stays in-memory.
- **Coded wire errors (Python).** `sxp.types.WireError` carries a portable `code` (`INVALID_FRAME`, `FRAME_TOO_LARGE`, `INVALID_ENVELOPE_SIGNATURE`, `REPLAY_DETECTED`, `STALE_ENVELOPE`). It is both an `SXPError` and a `ValueError`, so existing callers keep working. The HTTP server maps codes directly instead of parsing message text. It is not part of the 28 root exports.

### Changed

- `AgentKernel.call` and `acall` now share one set of admission, failure and completion stages. Only the handler invocation differs between them. Parity tests cover refunds on failure, elicitation, credential scrubbing and idempotent replay for both paths.
- `ReplayGuard.ttlMs` is a public read-only property in TypeScript.

### Documentation

- `llms.txt`, `docs/llms.txt` and `spec/SPEC.md` now state the real export count (28) and list all five examples.
- `spec/SPEC.md` documents freshness, the portable error codes and HTTP statuses, the HTTP verb mapping, and the single-line prefix rule. `SECURITY.md` explains replay and freshness and the trust boundary for upstream text. Reading a connector catalog still does not taint the branch. That is unchanged.

### Tests

- New suites: `test_call_parity`, `test_wire_hardening`, `test_http_bridge_effects`, `test_prefix_hardening` and `test_repo_invariants`. The last one enforces the zero-dependency rule, the 28 root exports, the naming rule, prefix stability, and that the docs state the real export count.
- The existing expected hashes in `conformance/vectors.json` are unchanged. Only the `wire_freshness` category was added.
