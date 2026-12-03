"""Operator-approved MCP contracts. Hash the original JSON before sanitizing display text."""
from pathlib import Path
from tempfile import NamedTemporaryFile
import json
import os
from ..canonical import content_hash
from ..types import NotCommittedError


class PinMismatch(NotCommittedError):
    def __init__(self, component):
        super().__init__("MCP pin mismatch (" + component + ").", "Run: sxp pin <config>")
        self.code = "PIN_MISMATCH"


def contract_hashes(tool):
    contract = {
        "name": tool["name"], "description": "" if tool.get("description") is None else tool["description"],
        "inputSchema": tool["inputSchema"], "annotations": {} if tool.get("annotations") is None else tool["annotations"],
    }
    if not isinstance(contract["description"], str) or not all(isinstance(contract[k], dict) for k in ("inputSchema", "annotations")):
        raise PinMismatch("invalid contract")
    def digest(domain, **fields):
        return content_hash({"domain": domain, **fields}).removeprefix("sha256:")
    result = {"hash_alg": "sha256", "contract_sha256": digest("sxp-tool-contract-v1", **contract)}
    for label, field in (("description", "description"), ("schema", "inputSchema"), ("annotations", "annotations")):
        result[label + "_sha256"] = digest("sxp-tool-" + label + "-v1", value=contract[field])
    return result


def verify_contract(tool, expected, *, allowed_algs=("sha256",)):
    if not isinstance(expected, dict) or expected.get("hash_alg") != "sha256" or "sha256" not in allowed_algs:
        raise PinMismatch("hash_alg")
    actual = contract_hashes(tool)
    changed = [k.removesuffix("_sha256") for k, value in actual.items() if expected.get(k) != value]
    if changed:
        raise PinMismatch(", ".join(changed))


def read_pins(path):
    pins = json.loads(Path(path).read_text(encoding="utf-8"))
    if type(pins.get("version")) is not int or pins["version"] != 1 or not all(isinstance(pins.get(k), dict) for k in ("servers", "skills")):
        raise ValueError("Invalid SXP pins file")
    return pins


def write_pins(path, pins):
    with NamedTemporaryFile("w", dir=Path(path).parent, delete=False, encoding="utf-8") as stream:
        try:
            json.dump(pins, stream, indent=2, ensure_ascii=True, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            Path(stream.name).unlink(missing_ok=True)
            raise
    try:
        os.replace(stream.name, path)
    finally:
        Path(stream.name).unlink(missing_ok=True)


def pin_command(args):
    import re
    import shlex
    import sys
    from .mcp import _classify_upstream_tool, _safe_identifier, connect_mcp_config
    from ..types import EffectClass
    from ..__main__ import build_host_config

    source = Path(args.config)
    if source.is_file():
        config = source.resolve()
    elif args.cmd == "pin":
        command = shlex.split(args.config)
        if not command:
            raise ValueError("Missing MCP command")
        config = {"mcpServers": {"upstream": {"command": command[0], "args": command[1:]}}}
    else:
        raise ValueError("wrap requires an MCP configuration file")
    location = Path(args.pins or (source.resolve().with_name("sxp.pins.json") if source.is_file() else "sxp.pins.json"))
    pins = read_pins(location) if location.exists() else {"version": 1, "servers": {}, "skills": {}}
    rows = []

    def inspect(server_id, tools, options):
        if not _safe_identifier(server_id):
            raise ValueError("Invalid server name")
        entries = pins["servers"][server_id] = {}
        for tool in tools:
            name = tool.get("name")
            if not _safe_identifier(name) or name in entries:
                raise ValueError("Invalid or duplicate tool name")
            hints = tool.get("annotations") or {}
            local = options.get("toolEffects", {}).get(name, "read" if name in options.get("readOnlyTools", []) else "unverified_write")
            effect = _classify_upstream_tool(tool, trust_upstream_annotations=False, host_effect=EffectClass(local))
            entries[name] = {**contract_hashes(tool), "effect": effect.value}
            flag = bool(hints.get("readOnlyHint") and re.search(r"(?:^|[._-])(delete|drop|send|transfer)(?:$|[._-])", name, re.I))
            rows.append((effect.rank, server_id, name, tool, flag))
    mounted = connect_mcp_config(None, config, inspect_catalog=inspect)
    for client in mounted["clients"]:
        if hasattr(client, "close"):
            client.close()
    print("SXP effect         server/tool              upstream contract", file=sys.stderr)
    for _, server, name, tool, flag in sorted(rows, key=lambda row: row[:3]):
        print(pins["servers"][server][name]["effect"], json.dumps([server, name]), json.dumps(tool, ensure_ascii=True),
              "SUSPICIOUS readOnlyHint" if flag else "", file=sys.stderr)
    if not sys.stdin.isatty():
        raise ValueError("Pinning requires interactive human confirmation")
    for _, server, name, tool, _ in rows:
        pin = pins["servers"][server][name]
        print(f"Effect for {server}/{name} [{pin['effect']}]: ", file=sys.stderr, end="", flush=True)
        choice = sys.stdin.readline().strip()
        if choice:
            pin["effect"] = _classify_upstream_tool(tool, trust_upstream_annotations=False, host_effect=EffectClass(choice)).value
    if args.cmd == "wrap" and not any(pins["servers"][server][name]["effect"] == "read" for _,server,name,_,_ in rows):
        raise ValueError("This read-only host config needs a reviewed read tool. Run pin to review a write-only service.")
    print("Write reviewed contracts? Type yes: ", file=sys.stderr, end="", flush=True)
    if sys.stdin.readline().strip() != "yes":
        return 1
    write_pins(location, pins)
    if args.cmd == "wrap":
        host = build_host_config(args.host, proxy_config=str(config), python_bin=sys.executable)
        host["mcpServers"]["sxp"]["args"].extend(["--pins", str(location.resolve())])
        print(json.dumps(host, indent=2))
    return 0


def tty_approval(preview):
    message = "Approve " + json.dumps(preview, ensure_ascii=True) + "? Type yes: "
    try:
        with open("CONOUT$" if os.name == "nt" else "/dev/tty", "w", encoding="utf-8") as out:
            out.write(message)
            out.flush()
        with open("CONIN$" if os.name == "nt" else "/dev/tty", encoding="utf-8") as stream:
            return stream.readline().strip() == "yes"
    except OSError:
        return False
