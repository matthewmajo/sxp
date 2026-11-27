# SXP conformance suite

The Python test suite and the compiled TypeScript SDK both run the cases in [vectors.json](vectors.json). They cover canonical UTF-8 JSON, signed envelopes, policy-addressed references, capabilities and clearance, reserve budgets, profile negotiation, L0 summary handling, grounded spans, hard rails, and MCP annotations.

```bash
PYTHONPATH=python python -m unittest discover -s python/tests -v
cd typescript && npm ci && npm test
```
