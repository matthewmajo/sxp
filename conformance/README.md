# SXP conformance suite

The Python test suite and the compiled TypeScript SDK both run the cases in [vectors.json](vectors.json). They cover canonical UTF-8 JSON, signed envelopes, policy-addressed references, capabilities and clearance, reserve budgets, profile negotiation, L0 summary handling, grounded spans, hard rails, and MCP annotations.

```bash
PYTHONPATH=python python -m unittest discover -s python/tests -v
cd typescript && npm ci && npm test
```

The `installed-packages` CI job builds the wheel, source distribution and npm tarball, then installs the wheel and tarball outside the checkout on Python 3.10 and Node 20. The `interop.py` and `interop.mjs` fixtures exercise signed HTTP in both directions, identical result REF IDs, per-client rails, replay rejection, and the MCP reference server over stdio. The job uploads the tested archives as `sxp-distributions`.
