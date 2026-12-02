# SXP conformance suite

The Python test suite and the compiled TypeScript SDK both run the cases in [vectors.json](vectors.json). They cover canonical UTF-8 JSON, signed envelopes, request freshness windows, policy-addressed references, capabilities and clearance, reserve budgets, profile negotiation, L0 summary handling, grounded spans, hard rails, and MCP annotations.

```bash
PYTHONPATH=python python -m unittest discover -s python/tests -v
cd typescript && npm ci && npm test
```

Run `PYTHONPATH=python python conformance/tool_host_adapter.py` for the optional host adapter. It runs an MCP server over stdio and verifies projected and full-text reads, host-approved writes, source-linked handoffs, and provider result ingestion.

Both SDKs also run [result projection fixtures](result-projection.json) against the same [policy](../examples/ticket-projection.json). Run `sxp test examples/ticket-projection.json conformance/result-projection.json` to check the policy from the CLI.

The `installed-packages` CI job builds the wheel, source distribution and npm tarball, then installs the wheel and tarball outside the checkout on Python 3.10 and Node 24. The `interop.py` and `interop.mjs` fixtures exercise signed HTTP in both directions, identical result REF IDs for ordinary and projected outputs, per-client rails, replay rejection, and the MCP reference server over stdio. The job uploads the tested archives as `sxp-distributions`.

The installed milestone tests exercise reviewed tool contracts, grants, direct server annotations, internal REF piping, branch checkpoints, skill activation and the sidecar CLI from both distributions. Shared fixtures also cover chained grants, signed leases and transfer descriptors, tool components and skill bundle hashes.
