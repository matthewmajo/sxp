# SXP Python SDK

Zero-dependency Python reference implementation and CLI for **SXP (Scoped Execution Protocol)** v1.0.0.

## Install

```bash
python -m pip install "https://github.com/matthewmajo/sxp/releases/download/v1.0.0/scoped_execution_protocol-1.0.0-py3-none-any.whl"
```

The distribution is named `scoped-execution-protocol`. Use `import sxp` in Python and `sxp` at the command line.

## Quickstart

```python
from sxp import AgentKernel, AppConnector, EffectClass, HardRail

app = AppConnector("notes", summary="Local markdown notes", untrusted=False)

@app.tool(effect=EffectClass.READ)
def search_notes(query: str, limit: int = 5):
    """Search saved markdown notes."""
    return {"query": query, "limit": limit}

kernel = AgentKernel(rails=[HardRail.require_preview_for_writes(), HardRail.block_tainted_egress()])
kernel.connect_app(app)
```

## CLI

```bash
python3 -m sxp host-config --host cursor --config .mcp.json
# or once installed:
sxp host-config --host cursor --config .mcp.json
```

## Documentation

- Repository: https://github.com/matthewmajo/sxp
- Specification: [spec/SPEC.md](https://github.com/matthewmajo/sxp/blob/main/spec/SPEC.md)
