"""Workspace policy and hook support. The shell classifier describes effects, it does not execute commands."""

from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
from .canonical import content_hash
from .grants import matches, micros
from .types import EffectClass, SXPError

LIST_FIELDS = {
    "protected_paths",
    "allowed_paths",
    "blocked_commands",
    "allowed_tools",
    "allowed_mcp_servers",
    "redact_fields",
}
PROTECTED = (
    ".env*",
    "**/.env*",
    ".git",
    "**/.git",
    ".git/**",
    "**/.git/**",
    "*.pem",
    "**/*.pem",
    "id_rsa*",
    "**/id_rsa*",
    ".sxp",
    ".sxp/**",
)
FLAGS = {
    "ls": {"-a", "-l", "-la", "-al", "-h", "-lh", "-1"},
    "cat": {"-n"},
    "head": set(),
    "tail": set(),
    "wc": {"-l", "-w", "-c", "-m"},
    "pwd": {"-P"},
    "rg": {"-n", "-i", "-F", "-l", "-w", "--fixed-strings", "--line-number"},
    "git status": {"--short", "--porcelain", "-s", "--branch"},
    "git log": {"--oneline", "--stat", "-1"},
    "git diff": {"--stat", "--name-only", "--cached", "--no-ext-diff", "--no-textconv"},
}
META = re.compile(r"[|;&<>$`\n\r\\*?\[\]{}~!#()]")
PATH_KEYS = {
    "path",
    "file_path",
    "paths",
    "files",
    "directory",
    "cwd",
    "source_path",
    "destination_path",
}


def denied(reason):
    return SXPError("WORKSPACE_POLICY", reason)


def _match_path(pattern, path):
    if os.name == "nt":
        pattern, path = pattern.casefold(), path.casefold()
    return (
        matches(pattern, path)
        or (pattern.startswith("**/") and matches(pattern[3:], path))
        or (not set("*?") & set(pattern) and path.startswith(pattern.rstrip("/") + "/"))
    )


def confined_path(workspace, path, policies=()):
    root = Path(workspace).resolve(strict=True)
    if (
        not isinstance(path, str)
        or not path
        or "\x00" in path
        or (os.sep != "\\" and "\\" in path)
        or ".." in Path(path).parts
    ):
        raise denied("Invalid workspace path")
    candidate = root / path
    try:
        relative = candidate.relative_to(root).as_posix()
        resolved = candidate.resolve().relative_to(root).as_posix()
    except (ValueError, OSError, RuntimeError):
        raise denied("Path escapes workspace") from None
    for name in (relative, resolved):
        if any(_match_path(p, name) for p in PROTECTED):
            raise denied("Protected workspace path")
        for policy in policies:
            if any(_match_path(p, name) for p in policy.get("protected_paths", [])):
                raise denied("Protected workspace path")
            if "allowed_paths" in policy and not any(
                _match_path(p, name) for p in policy["allowed_paths"]
            ):
                raise denied("Path outside policy")
    return resolved


def classify_shell(command, workspace, policies=()):
    if not isinstance(command, str) or not command or len(command) > 8192:
        return EffectClass.UNVERIFIED_WRITE
    if META.search(command):
        return EffectClass.IRREVERSIBLE
    try:
        tokens = shlex.split(command)
    except ValueError:
        return EffectClass.UNVERIFIED_WRITE
    if not tokens:
        return EffectClass.UNVERIFIED_WRITE
    verb, *args = tokens
    if verb in ("sudo", "eval", "rm", "chmod") or (
        verb == "git" and args[:1] in (["push"], ["reset"])
    ):
        return EffectClass.IRREVERSIBLE
    if verb == "git" and args:
        verb += " " + args.pop(0)
    if verb not in FLAGS:
        return EffectClass.UNVERIFIED_WRITE
    if any(
        matches(p, command) or matches(p, verb)
        for policy in policies
        for p in policy.get("blocked_commands", [])
    ):
        raise denied("Blocked command")
    paths = []
    options = True
    while args:
        arg = args.pop(0)
        if options and arg == "--":
            options = False
        elif options and arg.startswith("-"):
            if (
                arg == "-n"
                and verb in ("head", "tail")
                and args
                and re.fullmatch("[0-9]{1,6}", args[0])
            ):
                args.pop(0)
            elif arg not in FLAGS[verb]:
                return EffectClass.UNVERIFIED_WRITE
        else:
            paths.append(arg)
    if verb == "rg":
        if not paths:
            return EffectClass.UNVERIFIED_WRITE
        paths = paths[1:]  # the first positional argument is the pattern
    for path in paths or ["."]:
        confined_path(workspace, path, policies)
    return EffectClass.READ


def validate_policy(policy):
    if not isinstance(policy, dict) or policy.keys() - (
        LIST_FIELDS | {"max_effect", "max_spend_usd"}
    ):
        raise denied("Unsupported policy field")
    for k in policy.keys() & LIST_FIELDS:
        if not isinstance(policy[k], list) or any(
            not isinstance(x, str) or not x for x in policy[k]
        ):
            raise denied("Invalid policy list")
    if "max_effect" in policy:
        EffectClass(policy["max_effect"])
    if "max_spend_usd" in policy:
        micros(policy["max_spend_usd"])
    return policy


def _load_policies(root, markdown, companion, documents=None):
    policies = []
    for name in (markdown, companion):
        if documents is not None:
            if name not in documents:
                continue
            data = documents[name].decode("utf-8")
        else:
            p = root / name
            if p.is_symlink():
                raise denied("Policy files cannot be symlinks")
            if not p.exists():
                continue
            data = p.read_text(encoding="utf-8")
        if name == companion:
            policies.append(validate_policy(json.loads(data)))
            continue
        lines = iter(data.splitlines())
        for line in lines:
            if line.strip() != "```sxp-policy":
                continue
            body = []
            for line in lines:
                if line.strip() == "```":
                    break
                body.append(line)
            else:
                raise denied("Unclosed sxp-policy block")
            policies.append(validate_policy(json.loads("\n".join(body))))
    return policies


def workspace_policies(root):
    return _load_policies(
        Path(root).resolve(strict=True), "AGENTS.md", "sxp.policy.json"
    )


def load_skill(path):
    supplied = Path(path)
    if supplied.is_symlink():
        raise denied("Skill symlink refused")
    root = (supplied.parent if supplied.name == "SKILL.md" else supplied).resolve(
        strict=True
    )
    if not (root / "SKILL.md").is_file():
        raise denied("Missing SKILL.md")
    files = []
    documents = {}
    for p in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        if p.is_symlink() or not (p.is_file() or p.is_dir()):
            raise denied("Skill bundles require regular files")
        if p.is_file():
            relative = p.relative_to(root).as_posix()
            raw = p.read_bytes()
            files.append({"path": relative, "sha256": hashlib.sha256(raw).hexdigest()})
            if relative in ("SKILL.md", "sxp.skill.json"):
                documents[relative] = raw
    bundle = content_hash(
        {"domain": "sxp-skill-bundle-v1", "files": files}
    ).removeprefix("sha256:")
    return {
        "path": str(root),
        "hash_alg": "sha256",
        "bundle_sha256": bundle,
        "files": files,
        "policies": _load_policies(root, "SKILL.md", "sxp.skill.json", documents),
    }


def skill_key(skill, pins_path):
    return Path(
        os.path.relpath(skill["path"], Path(pins_path).resolve().parent)
    ).as_posix()


def policy_caveat(policy):
    fields = {
        "max_effect": "max_effect",
        "max_spend_usd": "max_spend_usd",
        "allowed_tools": "tools",
        "allowed_paths": "allowed_paths",
    }
    return {dest: policy[src] for src, dest in fields.items() if src in policy}


def paths_in_args(root, args):
    paths = []
    if isinstance(args, dict):
        for k, v in args.items():
            if k in PATH_KEYS:
                paths.extend(
                    confined_path(root, p) for p in (v if isinstance(v, list) else [v])
                )
            else:
                paths.extend(paths_in_args(root, v))
    elif isinstance(args, list):
        for v in args:
            paths.extend(paths_in_args(root, v))
    return paths


def enforce(workspace, policies, tool, args, effect):
    server = (
        tool.split("__")[1]
        if tool.startswith("mcp__") and tool.count("__") >= 2
        else tool.split(".")[0]
        if "." in tool
        else None
    )
    command = args.get("command")
    if command is not None and isinstance(command, str):
        inferred = classify_shell(command, workspace, policies)
        effect = max(effect, inferred, key=lambda e: e.rank)

    def check_paths(value):
        if isinstance(value, list):
            for item in value:
                check_paths(item)
        if isinstance(value, dict):
            for k, v in value.items():
                if k in PATH_KEYS:
                    for path in v if isinstance(v, list) else [v]:
                        confined_path(workspace, path, policies)
                else:
                    check_paths(v)

    check_paths(args)
    for policy in policies:
        if "allowed_tools" in policy and not any(
            matches(p, tool) for p in policy["allowed_tools"]
        ):
            raise denied("Tool outside policy")
        if (
            server
            and "allowed_mcp_servers" in policy
            and server not in policy["allowed_mcp_servers"]
        ):
            raise denied("Server outside policy")
        if effect.rank > EffectClass(policy.get("max_effect", "irreversible")).rank:
            raise denied("Effect exceeds policy")
        if (
            isinstance(command, str)
            and command.strip()
            and any(
                matches(p, command) or matches(p, command.split()[0])
                for p in policy.get("blocked_commands", [])
            )
        ):
            raise denied("Blocked command")
    return effect


def redact(value, fields):
    if isinstance(value, dict):
        return {
            k: "[REDACTED]" if k in fields else redact(v, fields)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v, fields) for v in value]
    return value


def pin_skill(path, location):
    from .bridges.pins import read_pins, write_pins
    import sys

    skill = load_skill(path)
    pins = (
        read_pins(location)
        if location.exists()
        else {"version": 1, "servers": {}, "skills": {}}
    )
    if location.resolve().is_relative_to(skill["path"]):
        raise denied("Place pins outside the bundle")
    print(
        json.dumps(
            {
                "files": skill["files"],
                "policy": skill["policies"],
                "hash_alg": skill["hash_alg"],
                "bundle_sha256": skill["bundle_sha256"],
            }
        ),
        file=sys.stderr,
    )
    if not sys.stdin.isatty():
        raise denied("Skill pinning requires interactive confirmation")
    print("Type yes to pin this complete bundle: ", file=sys.stderr, end="", flush=True)
    if sys.stdin.readline().strip() != "yes":
        return 1
    pins["skills"][skill_key(skill, location)] = {
        "hash_alg": skill["hash_alg"],
        "bundle_sha256": skill["bundle_sha256"],
    }
    write_pins(location, pins)
    return 0


def hook_decision(stage, payload, *, workspace, pins_path, store, allowed_algs=("sha256",)):
    from .bridges.mcp import _classify_upstream_tool
    from .bridges.pins import read_pins, verify_contract

    root = Path(workspace).resolve(strict=True)
    policies = workspace_policies(root)
    pins = (
        read_pins(pins_path)
        if Path(pins_path).exists()
        else {"servers": {}, "skills": {}}
    )
    tool = payload.get("tool_name", payload.get("tool"))
    args = payload.get("tool_input", payload.get("args", {}))
    session = payload.get("session_id", "default")
    if (
        not isinstance(session, str)
        or not session
        or not isinstance(tool, str)
        or not tool
        or not isinstance(args, dict)
    ):
        raise denied("Malformed hook payload")
    cost = micros(payload.get("quoted_cost_usd", args.get("amount", 0)))
    origin = payload.get("skill_path")
    if origin is not None:
        path = confined_path(root, origin)
        try:
            skill = load_skill(root / path)
            pin = pins["skills"][skill_key(skill, pins_path)]
            if (pin.get("hash_alg") != skill["hash_alg"] or skill["hash_alg"] not in allowed_algs
                    or pin.get("bundle_sha256") != skill["bundle_sha256"]):
                raise ValueError()
            policies += skill["policies"]
        except (OSError, AttributeError, KeyError, ValueError, SXPError):
            raise SXPError("SKILL_PIN_MISMATCH", "Unpinned or changed skill") from None
    ref = None
    if stage == "post-tool":
        result = payload.get("tool_response", payload.get("result"))
        safe = redact(result, {k for p in policies for k in p.get("redact_fields", [])})
        ref = content_hash(
            {"domain": "sxp-hook-output-v1", "session": session, "data": safe}
        )
        store.set("hook-ref:" + ref, safe)

    def update(prior):
        record = prior or {
            "spent_micros": 0,
            "tainted": False,
            "seq": 0,
            "head": None,
            "audit": [],
        }
        decision, reason = "allow", "Read permitted"
        if stage == "post-tool":
            record["tainted"] = True
            reason = "Output retained by the hook"
        else:
            try:
                effect = EffectClass.UNVERIFIED_WRITE
                if tool.startswith("mcp__"):
                    _, server, name = tool.split("__", 2)
                    pin = pins["servers"].get(server, {}).get(name)
                    if (
                        not pin
                        or not isinstance(payload.get("contract"), dict)
                        or payload["contract"].get("name") != name
                    ):
                        raise denied(
                            "Pinned MCP contract required. Run: sxp pin <config>"
                        )
                    verify_contract(payload["contract"], pin, allowed_algs=allowed_algs)
                    effect = _classify_upstream_tool(
                        payload["contract"], trust_upstream_annotations=False, host_effect=EffectClass(pin["effect"])
                    )
                elif tool.lower() in ("bash", "shell"):
                    effect = classify_shell(args.get("command"), root, policies)
                elif tool.lower() in ("read", "read_file", "glob", "grep"):
                    effect = EffectClass.READ
                effect = enforce(root, policies, tool, args, effect)
                if record["tainted"] and effect != EffectClass.READ:
                    raise denied("Tainted session cannot write")
                if any(
                    record["spent_micros"] + cost > micros(p["max_spend_usd"])
                    for p in policies
                    if "max_spend_usd" in p
                ):
                    raise denied("Session spend ceiling exceeded")
                if effect != EffectClass.READ:
                    decision, reason = "ask", "Operator approval required"
                record["spent_micros"] += cost
            except (ValueError, SXPError) as exc:
                decision, reason = "deny", str(exc)
        body = {
            "domain": "sxp-hook-audit-v1",
            "prev": record["head"],
            "seq": record["seq"] + 1,
            "stage": stage,
            "tool": tool,
            "decision": decision,
            "spent_micros": record["spent_micros"],
            "tainted": record["tainted"],
            "ref": ref,
        }
        record["seq"], record["head"] = body["seq"], content_hash(body)
        record["audit"] = [*record["audit"][-255:], body]
        result = {
            "decision": decision,
            "reason": reason,
            "ref": ref,
            "tainted": record["tainted"],
            "spent_usd": record["spent_micros"] / 1e6,
            "audit_head": record["head"],
        }
        return record, result

    return store.update_document("hook-session:" + session, update)


def hook_cli(args):
    import sys
    from .state import SQLiteStateStore

    root = Path(args.workspace).resolve(strict=True)
    path = Path(args.state or root / ".sxp" / "hooks.sqlite")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    store = SQLiteStateStore(path)
    try:
        raw = sys.stdin.buffer.read(1_048_577)
        if len(raw) > 1_048_576:
            raise denied("Hook frame too large")
        decision = hook_decision(
            args.stage,
            json.loads(raw),
            workspace=root,
            pins_path=args.pins or root / "sxp.pins.json",
            store=store,
        )
    except (OSError, ValueError, TypeError, AttributeError, KeyError, SXPError) as exc:
        decision = {
            "decision": "deny",
            "reason": str(exc)
            if isinstance(exc, SXPError)
            else "Malformed hook payload or policy",
        }
    finally:
        store.close()
    if args.format == "claude-code":
        if args.stage == "pre-tool":
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision["decision"],
                    "permissionDecisionReason": decision["reason"],
                }
            }
        else:
            info = {
                "hookEventName": "PostToolUse",
                "additionalContext": decision.get("ref") or decision["reason"],
            }
            if decision.get("ref"):
                info["updatedMCPToolOutput"] = {"ref": decision["ref"]}
            out = {"hookSpecificOutput": info}
    else:
        out = decision
    print(json.dumps(out, separators=(",", ":")))
    return 2 if decision["decision"] == "deny" and args.format == "generic" else 0
