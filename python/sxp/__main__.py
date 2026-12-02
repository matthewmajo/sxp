"""Zero-dependency CLI (`python3 -m sxp`) for Cursor, VS Code, Claude Desktop, & Claude Code."""
from __future__ import annotations
import argparse
import importlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from .apps import AppConnector
from .bridges.mcp import serve_mcp_stdio
from .bridges.mcp_proxy import serve_cli
from .canonical import canonical_bytes
from .kernel import AgentKernel
from .policy import ResultProjection
from .types import EffectClass, SXPError


def build_host_config(
    host: str,
    *,
    server_name: str = "sxp",
    target: Optional[str] = None,
    proxy_config: Optional[str] = None,
    progressive: bool = True,
    python_bin: str = "python3",
    trusted_input: bool = False,
    max_effect: EffectClass = EffectClass.READ,
) -> Dict[str, Any]:
    if proxy_config:
        args = ["-m", "sxp", "proxy", "--config", proxy_config]
    elif target:
        args = ["-m", "sxp", "serve", target]
    else:
        args = ["-m", "sxp", "proxy", "--config", ".mcp.json"]
    if progressive:
        args.append("--progressive")
    elif not target:
        args.append("--flat")
    if trusted_input:
        args.append("--trusted-input")
    if max_effect != EffectClass.READ:
        args.extend(["--max-effect", max_effect.value])
    entry: Dict[str, Any] = {"command": python_bin, "args": args}
    if host in ("vscode", "vscode-legacy"):
        return {"servers": {server_name: {"type": "stdio", **entry}}}
    return {"mcpServers": {server_name: entry}}


def host_config_notes(*, proxy: bool, trusted_input: bool) -> List[str]:
    """First-run guidance for the config `host-config` prints. It goes to stderr, so piped JSON stays valid."""
    notes: List[str] = []
    if proxy:
        notes.append(
            "note: this gateway starts read-only, and every upstream tool counts as unverified_write until you pin it, so no upstream tool runs yet.\n"
            '      On each server entry of your upstream config add "sxp": {"readOnlyTools": ["tool", ...]} for reads, or\n'
            '      "sxp": {"toolEffects": {"tool": "idempotent"}} for another effect. Only for a server you operate yourself,\n'
            "      add --trust-upstream-annotations to the args above so its own readOnlyHint/idempotentHint are believed."
        )
    if trusted_input:
        notes.append(
            "note: --trusted-input vouches for the arguments callers send. Each call runs in its own branch, so taint from one call's result is not\n"
            "      carried into the next. Rails still apply. Embed AgentKernel directly if you need taint tracked across calls."
        )
    return notes


def _load_object(spec: str) -> Any:
    if ":" not in spec:
        raise ValueError("Target must use 'module.path:attribute' syntax.")
    mod_name, attr_name = spec.split(":", 1)
    return getattr(importlib.import_module(mod_name), attr_name)


def _projection_command(command: str, policy_path: Path, input_path: Path) -> int:
    projection = ResultProjection(json.loads(policy_path.read_text(encoding="utf-8")))
    data = json.loads(input_path.read_text(encoding="utf-8"))
    if command == "explain":
        decision = projection.explain(data)
        print(json.dumps(decision))
        return 0 if decision["allowed"] else 1

    if not isinstance(data, list) or not data:
        raise ValueError("Expected a nonempty array of projection fixtures.")
    failed = []
    for index, case in enumerate(data, start=1):
        if not isinstance(case, dict) or set(case) != {"result", "expect"}:
            raise ValueError(f"Fixture {index} requires 'result' and 'expect' fields.")
        expected = case["expect"]
        if expected is not None and not isinstance(expected, dict):
            raise ValueError(f"Fixture {index} expects an object or null.")
        try:
            actual = projection.project(case["result"])
        except SXPError:
            actual = None
        if canonical_bytes(actual) != canonical_bytes(expected):
            failed.append(index)
    print(json.dumps({"total": len(data), "failed": failed}))
    return 1 if failed else 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="sxp", description="SXP (Scoped Execution Protocol) CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for action in ("pin", "wrap"):
        cmd = sub.add_parser(action, help="Review and pin upstream MCP tool contracts")
        cmd.add_argument("config", nargs="?" if action == "pin" else None)
        if action == "pin":
            cmd.add_argument("--skill", type=Path)
        cmd.add_argument("--pins")
        if action == "wrap":
            cmd.add_argument("--host", choices=["cursor", "claude"], required=True)

    hook = sub.add_parser("hook", help="Evaluate a harness pre- or post-tool event")
    hook.add_argument("stage", choices=["pre-tool", "post-tool"])
    hook.add_argument("--workspace", default=".")
    hook.add_argument("--state")
    hook.add_argument("--pins")
    hook.add_argument("--format", choices=["generic", "claude-code"], default="generic")

    p_cfg = sub.add_parser("host-config", help="Print drop-in JSON config for Cursor, VS Code, Claude Desktop, or Claude Code")
    p_cfg.add_argument("--host", choices=["cursor", "vscode", "vscode-legacy", "claude-desktop", "claude-code"], default="cursor")
    p_cfg.add_argument("--name", default="sxp")
    p_cfg.add_argument("--target", default=None)
    p_cfg.add_argument("--config", default=None)
    p_cfg.add_argument("--flat", action="store_true")

    p_srv = sub.add_parser("serve", help="Serve an SXP AppConnector or AgentKernel over MCP stdio")
    p_srv.add_argument("target")
    p_srv.add_argument("--progressive", action="store_true")

    p_prx = sub.add_parser("proxy", help="Proxy all servers in an existing .mcp.json behind one SXP gateway (stdio, or Streamable HTTP with --http)")
    p_prx.add_argument("--approve", choices=["tty"])
    p_prx.add_argument("--pins")
    p_prx.add_argument("--config", required=True)
    p_prx.add_argument("--progressive", action="store_true", default=True)
    p_prx.add_argument("--flat", action="store_true")
    p_prx.add_argument("--http", metavar="[HOST:]PORT", help="Serve Streamable HTTP instead of stdio (loopback by default)")
    p_prx.add_argument("--path", default="/mcp", help="HTTP endpoint path (default: /mcp)")
    p_prx.add_argument("--token-env", metavar="NAME", help="Environment variable holding the bearer token HTTP clients must send")
    p_prx.add_argument("--allow-unauthenticated", action="store_true", help="Serve HTTP without a token (any local process can then use this proxy)")
    p_prx.add_argument("--allowed-origin", action="append", metavar="ORIGIN", help="Browser origin allowed to call the HTTP endpoint (repeatable)")
    p_prx.add_argument("--allowed-host", action="append", metavar="HOST[:PORT]", help="Extra Host header value to accept (repeatable)")
    p_prx.add_argument("--trust-upstream-annotations", action="store_true", help="Believe each server's own readOnlyHint/idempotentHint to run its tools below unverified_write. Off by default: only tools pinned in sxp.readOnlyTools or sxp.toolEffects do")

    for command in (p_cfg, p_srv, p_prx):
        command.add_argument("--trusted-input", action="store_true", help="Vouch for the arguments callers send. Rails still apply, but taint is not tracked across calls")
        command.add_argument("--max-effect", type=EffectClass, choices=list(EffectClass), metavar="EFFECT",
                             help="Maximum effect for an AppConnector or proxy kernel (default: read)")

    for name, help_text in (("explain", "Explain a projection decision"), ("test", "Check projection fixtures")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("policy", type=Path)
        command.add_argument("input", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "hook":
        from .harness import hook_cli
        return hook_cli(args)
    if args.cmd in {"pin", "wrap"}:
        from .bridges.pins import pin_command
        try:
            if args.cmd == "pin" and args.skill:
                from .harness import pin_skill
                return pin_skill(args.skill, Path(args.pins or "sxp.pins.json"))
            if not args.config:
                parser.error("Provide a configuration, command, or --skill")
            return pin_command(args)
        except (ValueError, OSError, SXPError) as exc:
            parser.error(str(exc))
    if args.cmd in {"explain", "test"}:
        try:
            return _projection_command(args.cmd, args.policy, args.input)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    if args.cmd == "host-config":
        print(json.dumps(build_host_config(args.host, server_name=args.name, target=args.target, proxy_config=args.config, progressive=not args.flat, trusted_input=args.trusted_input, max_effect=args.max_effect or EffectClass.READ), indent=2))
        for note in host_config_notes(proxy=args.target is None, trusted_input=args.trusted_input):
            print(note, file=sys.stderr)
        return 0
    if args.cmd == "serve":
        obj = _load_object(args.target)
        if isinstance(obj, AppConnector):
            obj.serve_mcp_stdio(progressive_facade=args.progressive, trusted_input=args.trusted_input, max_effect=args.max_effect or EffectClass.READ)
            return 0
        if isinstance(obj, AgentKernel):
            if args.max_effect is not None:
                p_srv.error("Configure the maximum effect on the exported AgentKernel capability.")
            serve_mcp_stdio(obj, progressive_facade=args.progressive, trusted_input=args.trusted_input)
            return 0
        raise TypeError(f"{args.target} must be an AppConnector or AgentKernel.")
    if args.cmd == "proxy":
        if args.http is None and (args.token_env or args.allow_unauthenticated or args.allowed_origin or args.allowed_host):
            p_prx.error("The token, origin and host options apply only with --http.")
        return serve_cli(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
