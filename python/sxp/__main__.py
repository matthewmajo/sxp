"""Zero-dependency CLI (`python3 -m sxp`) for Cursor, VS Code, Claude Desktop, & Claude Code."""
from __future__ import annotations
import argparse
import importlib
import json
from typing import Any, Dict, Optional
from .apps import AppConnector
from .bridges.mcp import connect_mcp_config, serve_mcp_stdio
from .kernel import AgentKernel
from .security import HardRail


def build_host_config(
    host: str,
    *,
    server_name: str = "sxp",
    target: Optional[str] = None,
    proxy_config: Optional[str] = None,
    progressive: bool = True,
    python_bin: str = "python3",
) -> Dict[str, Any]:
    if proxy_config:
        args = ["-m", "sxp", "proxy", "--config", proxy_config]
    elif target:
        args = ["-m", "sxp", "serve", target]
    else:
        args = ["-m", "sxp", "proxy", "--config", ".mcp.json"]
    if progressive:
        args.append("--progressive")
    entry: Dict[str, Any] = {"command": python_bin, "args": args}
    if host == "vscode-legacy":
        return {"servers": {server_name: {"type": "stdio", **entry}}}
    return {"mcpServers": {server_name: entry}}


def _load_object(spec: str) -> Any:
    if ":" not in spec:
        raise ValueError("Target must use 'module.path:attribute' syntax.")
    mod_name, attr_name = spec.split(":", 1)
    return getattr(importlib.import_module(mod_name), attr_name)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="sxp", description="SXP (Scoped Execution Protocol) CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_cfg = sub.add_parser("host-config", help="Print drop-in JSON config for Cursor, VS Code, Claude Desktop, or Claude Code")
    p_cfg.add_argument("--host", choices=["cursor", "vscode", "vscode-legacy", "claude-desktop", "claude-code"], default="cursor")
    p_cfg.add_argument("--name", default="sxp")
    p_cfg.add_argument("--target", default=None)
    p_cfg.add_argument("--config", default=None)
    p_cfg.add_argument("--flat", action="store_true")

    p_srv = sub.add_parser("serve", help="Serve an SXP AppConnector or AgentKernel over MCP stdio")
    p_srv.add_argument("target")
    p_srv.add_argument("--progressive", action="store_true")

    p_prx = sub.add_parser("proxy", help="Proxy all servers in an existing .mcp.json behind one SXP stdio gateway")
    p_prx.add_argument("--config", required=True)
    p_prx.add_argument("--progressive", action="store_true", default=True)
    p_prx.add_argument("--flat", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "host-config":
        print(json.dumps(build_host_config(args.host, server_name=args.name, target=args.target, proxy_config=args.config, progressive=not args.flat), indent=2))
        return 0
    if args.cmd == "serve":
        obj = _load_object(args.target)
        if isinstance(obj, AppConnector):
            obj.serve_mcp_stdio(rails=[HardRail.require_preview_for_writes(), HardRail.block_tainted_egress()], progressive_facade=args.progressive)
            return 0
        if isinstance(obj, AgentKernel):
            serve_mcp_stdio(obj, progressive_facade=args.progressive)
            return 0
        raise TypeError(f"{args.target} must be an AppConnector or AgentKernel.")
    if args.cmd == "proxy":
        kernel = AgentKernel(agent_id="sxp-proxy", rails=[HardRail.require_preview_for_writes(), HardRail.block_tainted_egress()])
        res = connect_mcp_config(kernel, args.config)
        try:
            serve_mcp_stdio(kernel, progressive_facade=(not args.flat))
        finally:
            for c in res["clients"]:
                if hasattr(c, "close"):
                    c.close()
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
