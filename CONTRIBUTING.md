# Contributing to SXP (Scoped Execution Protocol)

SXP is designed to remain **minimally simple, zero-dependency in its core, and bit-for-bit interoperable across every runtime**.

## Guiding Principles

Before proposing a feature or PR, check it against the SXP Hourglass Rule:

1. **Does it belong in the 7-field Core Envelope?** Only universal invariants (identity/causality, capability/taint, budgets, effects, hard rails, provenance, profile/payload) belong in the core.
2. **Does it belong in a Pluggable Profile?** Domain-specific or future capabilities (realtime streaming, enclaves, skill bundles, robotics, latent tensors) must live in a Profile and **cannot** weaken Core Envelope invariants.
3. **Does it belong in the Cognitive Projection Layer?** Anything that improves how LLMs read or act on state belongs in Projection, never as wire bloat.
4. **Zero-dependency core:** `sxp` (Python) and `scoped-execution-protocol` (TypeScript) must run using only language standard libraries.

## Conformance Certification

Any new language SDK or core modification **must** pass `conformance/vectors.json`:

```bash
# Python
PYTHONPATH=python python3 -m unittest discover -s python/tests -v

# TypeScript / Node.js
cd typescript && npm ci && npm test
```

## Pull Request Checklist

- [ ] Core remains zero-dependency.
- [ ] All conformance vectors pass without modifying expected hashes unless bumping the spec version.
- [ ] New security or lifecycle invariants include regression tests.
- [ ] Projection changes preserve prefix-cache immutability (no dynamic timestamps or counters in the prefix).
