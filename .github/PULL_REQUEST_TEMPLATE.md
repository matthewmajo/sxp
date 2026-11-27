## Summary
Describe the changes and link any relevant issue.

## Checklist
- [ ] Core packages (`sxp` and `@sxp/core`) remain strictly zero-dependency.
- [ ] All conformance vectors (`conformance/vectors.json`) pass in both Python and Node.js without altering expected hashes (unless bumping spec version).
- [ ] Python tests, examples, and TypeScript strict typecheck/build/tests pass locally.
- [ ] Prefix-cache immutability is preserved (no dynamic timestamps or counters in the immutable prefix).
- [ ] Security/privacy invariants include regression tests where applicable.
