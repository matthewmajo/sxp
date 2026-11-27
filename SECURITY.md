# Security Policy

## Threat Model Summary

SXP enforces five structural security boundaries below the model reasoning layer:

1. **Monotonic Branch Tainting:** Reading untrusted data monotonically taints the active causal branch and sheds privileged capabilities. Use `QuarantinedReducer` to extract strict primitive schemas from untrusted sources without tainting a privileged parent branch.
2. **Attenuating Capabilities:** Tokens can only strictly narrow permissions, resource scopes, effect ceilings, and TTL across hops.
3. **Hard Rails:** Cryptographically pinned constraints enforced in the runtime dispatcher before any tool or remote call executes.
4. **Receiver-Side L0 Extraction:** Untrusted senders cannot spoof summaries (`L0`); receivers extract deterministic `L0` views over `L1` and surface unprojected-field anomalies.
5. **CAS Preview Leases:** State-changing calls bind confirmation tokens to a cryptographic state hash and expiry lease to prevent TOCTOU drift.

## Honest Non-Goals

No wire protocol can solve:
- Subjective semantic truthfulness (the Semantic Oracle Gap).
- Soft persuasion within allowed text channels.
- Legal enforcement of cross-organizational liability.

## Reporting a Vulnerability

Please open a private security advisory on GitHub at [matthewmajo/sxp/security/advisories/new](https://github.com/matthewmajo/sxp/security/advisories/new) with reproduction steps and the affected component (`core`, `membrane`, or `profile`). Do not disclose zero-day exploits publicly before a patch is available.

Repository: https://github.com/matthewmajo/sxp
