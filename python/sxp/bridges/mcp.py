"""Bidirectional MCP JSON-RPC 2.0 bridge (inbound server, outbound server/tool wrapper,
stdlib stdio/HTTP clients, and 1-line `.mcp.json` config importer)."""
from __future__ import annotations
import asyncio
import base64
import json
import urllib.error
import os
import pathlib
import re
import subprocess
import sys
from contextlib import ExitStack
from typing import Any, Callable, Dict, IO, Iterable, List, Mapping, Optional
import urllib.parse
import urllib.request
from .pins import PinMismatch, contract_hashes, read_pins, verify_contract
from .. import __version__
from ..apps import AppConnector, ElicitationNeeded
from ..canonical import content_hash
from ..policy import ResultProjection
from ..privacy import Clearance, DataPolicy
from ..projection import single_line
from ..transport import MAX_FRAME_BYTES
from ..types import DataClassification, EffectClass, PrivacyViolationError, Provenance, ProvenanceRoot, WrappedResult

_MCP_VERSION = "2025-06-18"


MCP_PROTOCOL_VERSION = "2026-07-28"
_META = "io.modelcontextprotocol/"

def _limit(value: int) -> int:
    if type(value) is not int or not 1 <= value <= MAX_FRAME_BYTES:
        raise ValueError("Invalid MCP frame byte limit.")
    return value


_MAX_UNTRUSTED_TEXT = 1024
_MAX_IDENTIFIER = 256
_MAX_SCHEMA_DEPTH = 32


def _untrusted_text(value: Any, limit: int = _MAX_UNTRUSTED_TEXT) -> str:
    """Upstream prose is shown to downstream models: keep it on one line and bounded, so it cannot open its own section."""
    text = single_line(value) if isinstance(value, str) else ""
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "\u2026"


def _safe_identifier(value: Any) -> bool:
    """A tool name or resource URI that is nonempty, bounded and free of line breaks and control characters."""
    return isinstance(value, str) and 0 < len(value) <= _MAX_IDENTIFIER and single_line(value) == value


def _clean_schema(node: Any, depth: int = 0) -> Any:
    """Flatten the prose (`description`, `title`) inside an upstream JSON Schema; the structure is left as declared."""
    if depth > _MAX_SCHEMA_DEPTH:
        return {}
    if isinstance(node, dict):
        return {
            key: _untrusted_text(value) if key in ("description", "title") and isinstance(value, str) else _clean_schema(value, depth + 1)
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [_clean_schema(item, depth + 1) for item in node]
    return node

def _modern_request(request: Dict[str, Any]) -> Dict[str, Any]:
    params = dict(request.get("params") or {})
    meta = {**params.get("_meta", {}), _META + "protocolVersion": MCP_PROTOCOL_VERSION}
    meta.setdefault(_META + "clientCapabilities", {})
    return {**request, "params": {**params, "_meta": meta}}

def parse_www_authenticate(header_value: str) -> Dict[str, str]:
    """Parse RFC 6750 / OAuth 2.1 `WWW-Authenticate` Bearer challenge parameters."""
    return {m.group(1): m.group(2) for m in _WWW_AUTH_PARAM_RE.finditer(header_value or "")}


def _mcp_target_name(method: str, params: Dict[str, Any]) -> Optional[str]:
    if method in ("tools/call", "prompts/get"):
        n = params.get("name")
        return str(n) if n is not None else None
    if method == "resources/read":
        u = params.get("uri")
        return str(u) if u is not None else None
    return None


def _header_value(value: str) -> str:
    if (value.strip() != value or not re.fullmatch(r"[\x20-\x7e\t]*", value)
            or value.startswith("=?base64?") and value.endswith("?=")):
        return "=?base64?" + base64.b64encode(value.encode()).decode() + "?="
    return value


def _header_matches(header: Optional[str], expected: Optional[str]) -> bool:
    if header is None or expected is None:
        return header == expected
    if header.startswith("=?base64?") and header.endswith("?="):
        try:
            return base64.b64decode(header[9:-2], validate=True).decode() == expected
        except (ValueError, UnicodeError):
            return False
    return header == expected

def _initialize_request() -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": "sxp-mcp-init", "method": "initialize", "params": {
        "protocolVersion": _MCP_VERSION, "clientInfo": {"name": "sxp", "version": __version__}, "capabilities": {},
    }}


def _initialized_notification() -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "method": "notifications/initialized"}


def _validate_initialization(response: Dict[str, Any]) -> str:
    version = (response.get("result") or {}).get("protocolVersion")
    if version != _MCP_VERSION:
        raise ValueError(f"MCP peer did not negotiate {_MCP_VERSION}.")
    return version

_WWW_AUTH_PARAM_RE = re.compile(r'([A-Za-z0-9_]+)="([^"]*)"')
_ENV_EXPR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand_env_vars(value: Any, env_source: Optional[Dict[str, str]] = None) -> Any:
    env_map = os.environ if env_source is None else env_source
    if isinstance(value, str):
        return _ENV_EXPR_RE.sub(lambda m: env_map.get(m.group(1), m.group(2) if m.group(2) is not None else ""), value)
    if isinstance(value, list):
        return [_expand_env_vars(v, env_map) for v in value]
    if isinstance(value, dict):
        return {k: _expand_env_vars(v, env_map) for k, v in value.items()}
    return value


def map_mcp_annotations_to_effect(
    annotations: Optional[Dict[str, Any]],
    *,
    default_mutating: bool = False,
) -> EffectClass:
    """Map MCP 2025-06-18 ToolAnnotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`) to SXP EffectClass."""
    if isinstance(annotations, dict):
        if annotations.get("readOnlyHint") is True:
            return EffectClass.READ
        if annotations.get("destructiveHint") is True:
            return EffectClass.IRREVERSIBLE
        if annotations.get("idempotentHint") is True:
            return EffectClass.IDEMPOTENT
        if annotations.get("readOnlyHint") is False:
            return EffectClass.UNVERIFIED_WRITE
    return EffectClass.UNVERIFIED_WRITE if default_mutating else EffectClass.READ


def _host_effects(tool_effects: Optional[Mapping[str, Any]]) -> Dict[str, EffectClass]:
    """Validate the host's own tool -> effect map. It is the one input here that is trusted, so a typo is an error."""
    pins: Dict[str, EffectClass] = {}
    for name, effect in (tool_effects or {}).items():
        if not isinstance(name, str) or not name:
            raise ValueError("tool_effects must be keyed by tool name.")
        try:
            pins[name] = effect if isinstance(effect, EffectClass) else EffectClass(effect)
        except ValueError:
            raise ValueError(f"tool_effects has an unknown effect class for tool {ascii(name)[:80]}.") from None
    return pins


def _classify_upstream_tool(tool: Dict[str, Any], *, trust_upstream_annotations: bool, host_effect: Optional[EffectClass]) -> EffectClass:
    """The effect an imported tool runs at. A server describes itself, so what it says can raise a tool's risk but never lower it.

    The starting point is what the host decided (`host_effect`), else the fail-closed default `unverified_write`, else,
    only when the host opted in with `trust_upstream_annotations`, what the server's annotations map to. Then anything the
    server says that makes the tool more dangerous is believed: `destructiveHint: true` is `irreversible`, and
    `readOnlyHint: false` is at least `unverified_write`. `readOnlyHint: true` and `idempotentHint: true` never lower it.
    """
    annotations = tool.get("annotations")
    annotations = annotations if isinstance(annotations, dict) else {}
    if host_effect is not None:
        effect = host_effect
    elif trust_upstream_annotations:
        effect = map_mcp_annotations_to_effect(annotations, default_mutating=True)
    else:
        effect = EffectClass.UNVERIFIED_WRITE
    if annotations.get("readOnlyHint") is False and effect.rank < EffectClass.UNVERIFIED_WRITE.rank:
        effect = EffectClass.UNVERIFIED_WRITE
    if annotations.get("destructiveHint") is True and effect.rank < EffectClass.IRREVERSIBLE.rank:
        effect = EffectClass.IRREVERSIBLE
    return effect


def effect_to_mcp_annotations(effect: EffectClass = EffectClass.UNVERIFIED_WRITE, *, open_world: Optional[bool] = None) -> Dict[str, bool]:
    if open_world is not None and type(open_world) is not bool:
        raise ValueError("open_world must be a boolean")
    read = effect == EffectClass.READ
    return {
        "readOnlyHint": read,
        "destructiveHint": effect not in (EffectClass.READ, EffectClass.IDEMPOTENT, EffectClass.SOFT_HOLD, EffectClass.BEST_EFFORT_UNDO),
        "idempotentHint": read or effect == EffectClass.IDEMPOTENT,
        "openWorldHint": not read if open_world is None else open_world,
    }


def _sse_messages(lines: Iterable[str]) -> Iterable[Dict[str, Any]]:
    data = []
    for line in lines:
        line = line.rstrip("\r\n")
        if not line and data:
            payload = "\n".join(data)
            data.clear()
            if payload != "[DONE]":
                message = json.loads(payload)
                if isinstance(message, dict):
                    yield message
        elif line.startswith("data:"):
            data.append(line[5:].removeprefix(" "))


def _parse_mcp_http_response(raw_text: str, content_type: str = "application/json") -> Dict[str, Any]:
    if "text/event-stream" in content_type.lower():
        last_obj: Optional[Dict[str, Any]] = None
        for obj in _sse_messages(raw_text.splitlines()):
            last_obj = obj
        if last_obj is None:
            raise ValueError("Empty text/event-stream response from MCP server.")
        return last_obj
    return json.loads(raw_text)


def wrap_mcp_tool(
    tool_name: str,
    mcp_call_fn: Callable[[str, Dict[str, Any]], Any],
    *,
    server_origin: str,
    mutating: bool = False,
    description: str = "",
    sink_clearance: Optional[Clearance] = None,
    output_policy: Optional[DataPolicy] = None,
) -> Dict[str, Any]:
    def handler(args: Dict[str, Any]) -> Dict[str, Any]:
        raw = mcp_call_fn(tool_name, args)
        prov = Provenance(
            roots=[ProvenanceRoot(hash=content_hash({"origin": server_origin, "tool": tool_name, "raw": raw}), origin=f"mcp://{server_origin}/{tool_name}", substrate=f"mcp:{server_origin}", verified=False)],
            substrate=f"mcp:{server_origin}",
        )
        return WrappedResult(data=raw, provenance=prov)

    return {
        "name": tool_name,
        "fn": handler,
        "effect": EffectClass.UNVERIFIED_WRITE if mutating else EffectClass.READ,
        "untrusted": True,
        "external_egress": mutating,
        "description": description or f"Wrapped MCP tool '{tool_name}' from {server_origin}",
        "sink_clearance": sink_clearance or Clearance(max_classification=DataClassification.INTERNAL),
        "output_policy": output_policy or DataPolicy(classification=DataClassification.INTERNAL),
    }


def wrap_mcp_server(
    app_id: str,
    *,
    server_origin: str,
    rpc_fn: Callable[[Dict[str, Any]], Dict[str, Any]],
    mutating_tools: Optional[Iterable[str]] = None,
    read_only_tools: Optional[Iterable[str]] = None,
    result_projections: Optional[Dict[str, ResultProjection]] = None,
    summary: str = "",
    sink_clearance: Optional[Clearance] = None,
    trust_upstream_annotations: bool = False,
    tool_effects: Optional[Mapping[str, Any]] = None,
    taint_on_catalog_read: bool = False,
    contract_pins: Optional[Dict[str, Any]] = None,
    on_pin=None,
) -> AppConnector:
    """Collapse an entire legacy MCP server into ONE progressive L0/L1/L2 AppConnector.

    Everything the server says about itself is untrusted text: descriptions and schema prose are flattened to one
    bounded line, and a tool or resource whose name has line breaks or control characters is not exposed (it is listed
    in `connector.rejected`).

    Effects fail closed. A tool runs as `unverified_write` unless the host says otherwise: name it in `tool_effects`
    (tool -> effect class) or `read_only_tools`, or opt in with `trust_upstream_annotations=True` to believe the server's
    own annotations. Either way a server can only make a tool more dangerous (`destructiveHint: true` is `irreversible`,
    `readOnlyHint: false` is at least `unverified_write`); its `readOnlyHint: true` and `idempotentHint: true` never
    lower a tool. A host pin is a floor, not a ceiling, for the same reason.

    With `taint_on_catalog_read=True`, inspecting this server's catalog handle (its tool descriptions) taints the reading
    branch as untrusted data. It is off by default, which keeps ordinary MCP ergonomics. It covers that handle only: not
    descriptions mounted into tool schemas, and not an MCP proxy, whose per-call branches discard taint.
    """
    mut_set = set(mutating_tools or ())
    read_only_set = set(read_only_tools or ())
    host_effects = {**{name: EffectClass.READ for name in read_only_set}, **_host_effects(tool_effects)}
    connector = _McpConnector(
        app_id,
        summary=_untrusted_text(summary or f"Bridged MCP server at {server_origin}"),
        untrusted=True,
        cross_boundary=True,
        sink_clearance=sink_clearance or Clearance(max_classification=DataClassification.INTERNAL),
        taint_on_catalog_read=taint_on_catalog_read,
    )

    projections = result_projections or {}
    for projection in projections.values():
        if not isinstance(projection, ResultProjection):
            raise TypeError("Expected a compiled ResultProjection.")
    unseen_projections = set(projections)
    connector.rejected = []
    catalog_names = set()
    for t in _list_mcp(rpc_fn, "tools", optional=False):
        tname = t.get("name") if isinstance(t, dict) else None
        if not _safe_identifier(tname):
            connector.rejected.append("tool " + ascii(tname)[:80])
            continue
        if contract_pins is not None:
            if tname in catalog_names:
                raise PinMismatch("duplicate name")
            pin = contract_pins.get(tname)
            if pin is None:
                candidate = {**contract_hashes(t), "effect": host_effects.get(tname, EffectClass.UNVERIFIED_WRITE).value}
                if on_pin is None or on_pin(app_id, t, candidate.copy()) is not True:
                    raise PinMismatch("unpinned tool")
                contract_pins[tname] = pin = candidate
            verify_contract(t, pin)
            host_effects[tname] = EffectClass(pin["effect"])
        catalog_names.add(tname)
        unseen_projections.discard(tname)
        is_mut = tname in mut_set

        def _make_action(tool_name: str, projected: bool, metadata):
            def _run(args: Dict[str, Any]) -> Dict[str, Any]:
                if contract_pins is not None:
                    matches = [entry for entry in _list_mcp(rpc_fn, "tools", optional=False) if entry.get("name") == tool_name]
                    if len(matches) != 1:
                        raise PinMismatch("name")
                    verify_contract(matches[0], contract_pins[tool_name])
                    if matches[0].get("_meta") != metadata:
                        raise PinMismatch("metadata")
                resp = rpc_fn({"jsonrpc": "2.0", "id": f"sxp-call-{tool_name}", "method": "tools/call", "params": {"name": tool_name, "arguments": args}})
                if "error" in resp:
                    if projected:
                        raise RuntimeError("Upstream MCP tool returned an execution error.")
                    raise RuntimeError(f"MCP error: {resp['error'].get('message')}")
                raw = resp.get("result")
                if isinstance(raw, dict) and raw.get("resultType") == "input_required":
                    raise ElicitationNeeded("The upstream MCP tool requires input.")
                if isinstance(raw, dict) and raw.get("isError"):
                    raise RuntimeError("Upstream MCP tool returned an execution error.")
                prov = Provenance(
                    roots=[ProvenanceRoot(hash=content_hash({"origin": server_origin, "tool": tool_name, "raw": raw}), origin=f"mcp://{server_origin}/{tool_name}", substrate=f"mcp:{server_origin}", verified=False)],
                    substrate=f"mcp:{server_origin}",
                )
                return WrappedResult(data=raw, provenance=prov)
            return _run

        eff = _classify_upstream_tool(t, trust_upstream_annotations=trust_upstream_annotations, host_effect=host_effects.get(tname))
        if is_mut and eff.rank < EffectClass.UNVERIFIED_WRITE.rank:
            eff = EffectClass.UNVERIFIED_WRITE
        meta = t.get("_meta") if isinstance(t.get("_meta"), dict) else {}
        declared = meta.get("io.sxp/effect")
        if isinstance(declared, str) and declared in EffectClass._value2member_map_ and EffectClass(declared).rank > eff.rank:
            eff = EffectClass(declared)
        upstream_policy = meta.get("io.sxp/policy")
        output_policy = connector.default_data_policy
        if upstream_policy is not None:
            if not isinstance(upstream_policy, dict):
                raise ValueError("Invalid MCP output policy.")
            output_policy = output_policy.merge_watermark(DataPolicy.from_dict(upstream_policy))
        if tname in projections and eff != EffectClass.READ:
            raise ValueError("MCP result projections require a read tool: pin it in read_only_tools or tool_effects, or opt in to trust_upstream_annotations.")
        connector.action(
            tname,
            _make_action(tname, tname in projections, t.get("_meta")),
            description=_untrusted_text(t.get("description", "")),
            effect=eff,
            input_schema=_clean_schema(t["inputSchema"]) if isinstance(t.get("inputSchema"), dict) and t["inputSchema"] else {"type": "object"},
            untrusted=True,
            external_egress=(eff != EffectClass.READ),
            result_projection=projections.get(tname),
            output_policy=output_policy,
        )

    if unseen_projections:
        raise ValueError("Result projections must name tools advertised by the MCP server.")

    if contract_pins is not None:
        if set(contract_pins) - catalog_names:
            raise PinMismatch("missing tool")
        return connector

    for r in _list_mcp(rpc_fn, "resources", optional=True):
        uri = r.get("uri") if isinstance(r, dict) else None
        if not _safe_identifier(uri):
            connector.rejected.append("resource " + ascii(uri)[:80])
            continue

        def _make_reader(resource_uri: str):
            def _read() -> Any:
                resp = rpc_fn({"jsonrpc": "2.0", "id": f"sxp-read-{resource_uri}", "method": "resources/read", "params": {"uri": resource_uri}})
                if "error" in resp:
                    raise RuntimeError(f"MCP resource error: {resp['error'].get('message')}")
                return resp.get("result")
            return _read

        connector.resource(
            uri, _make_reader(uri), description=_untrusted_text(r.get("description", "")),
            mime_type=_untrusted_text(r.get("mimeType"), 128) or "application/json", untrusted=True,
        )
    return connector


class _McpConnector(AppConnector):
    """An upstream connector whose results already use MCP response shapes."""

    rejected: List[str]  # tools and resources that were not exposed because their names were unsafe


def _list_mcp(rpc_fn: Callable[[Dict[str, Any]], Dict[str, Any]], kind: str, *, optional: bool) -> Iterable[Dict[str, Any]]:
    params: Dict[str, Any] = {}
    seen = set()
    while True:
        resp = rpc_fn({"jsonrpc": "2.0", "id": f"sxp-list-{kind}-{len(seen)}", "method": f"{kind}/list", "params": params})
        if "error" in resp:
            if optional and not seen and resp["error"].get("code") == -32601:
                return
            raise RuntimeError(f"MCP {kind}/list failed: {resp['error'].get('message')}")
        result = resp.get("result") or {}
        yield from result.get(kind, [])
        cursor = result.get("nextCursor")
        if not cursor:
            return
        if not isinstance(cursor, str) or cursor in seen:
            raise ValueError(f"Invalid MCP {kind}/list cursor.")
        seen.add(cursor)
        params = {"cursor": cursor}


class McpStdioClient:
    def __init__(self, command: str, args: Optional[List[str]] = None, *, env: Optional[Dict[str, str]] = None, cwd: Optional[str] = None, max_response_bytes: int = MAX_FRAME_BYTES, stateless: bool = False) -> None:
        self.max_response_bytes = _limit(max_response_bytes)
        self.stateless = stateless
        self.command = command
        self.args = list(args or [])
        self.env = env
        self.cwd = cwd
        self._proc: Optional[subprocess.Popen[bytes]] = None

    def start(self) -> None:
        if self._proc is not None:
            return
        proc_env = {**os.environ, **{k: str(v) for k, v in (self.env or {}).items()}}
        self._proc = subprocess.Popen([self.command, *self.args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=proc_env, cwd=self.cwd)
        try:
            if self.stateless:
                discovery = self.rpc({"jsonrpc": "2.0", "id": "sxp-discover", "method": "server/discover"})
                if MCP_PROTOCOL_VERSION not in discovery.get("result", {}).get("supportedVersions", []):
                    raise ValueError("MCP peer does not support stateless discovery.")
            else:
                _validate_initialization(self.rpc(_initialize_request()))
                self.rpc(_initialized_notification())
        except Exception:
            self.close()
            raise

    def rpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        if self._proc is None:
            self.start()
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        if self.stateless:
            request = _modern_request(request)
        self._proc.stdin.write((json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8"))
        self._proc.stdin.flush()
        if "id" not in request:
            return {}
        req_id = request.get("id")
        while True:
            raw = self._proc.stdout.readline(self.max_response_bytes + 1)
            if len(raw) > self.max_response_bytes:
                self.close()
                raise ValueError("MCP stdio frame exceeds byte limit.")
            if not raw:
                raise RuntimeError(f"MCP stdio server '{self.command}' closed unexpectedly.")
            if not raw.strip():
                continue
            msg = json.loads(raw.decode("utf-8"))
            if "method" in msg and "id" in msg:
                reply = {"jsonrpc": "2.0", "id": msg["id"]}
                if msg["method"] == "ping":
                    reply["result"] = {}
                else:
                    reply["error"] = {"code": -32601, "message": "Method not supported"}
                self._proc.stdin.write((json.dumps(reply) + "\n").encode("utf-8"))
                self._proc.stdin.flush()
                continue
            if "id" not in msg:
                continue  # Skip server-initiated JSON-RPC notifications
            if req_id is not None and msg.get("id") != req_id:
                continue
            return msg

    def close(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2.0)
            except Exception:
                self._proc.kill()
                self._proc.wait()
            finally:
                self._proc.stdin.close()
                self._proc.stdout.close()
                self._proc = None

    def __enter__(self) -> "McpStdioClient":
        self.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class McpHttpClient:
    def __init__(self, url: str, *, headers: Optional[Dict[str, str]] = None, timeout_s: float = 15.0,
                 max_response_bytes: int = MAX_FRAME_BYTES, protocol_version: str = MCP_PROTOCOL_VERSION,
                 token_provider: Optional[Callable[[str, Dict[str, str]], Optional[str]]] = None) -> None:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Only http:// and https:// URLs are permitted (got {url!r}).")
        self.max_response_bytes = _limit(max_response_bytes)
        self.stateless = protocol_version == MCP_PROTOCOL_VERSION
        self.token_provider = token_provider
        self.url = url
        self.headers = dict(headers or {})
        self.timeout_s = timeout_s
        self.session_id: Optional[str] = None
        self.protocol_version: Optional[str] = None

    def rpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        if self.stateless and request.get("method") != "initialize":
            return self._post(_modern_request(request))
        if request.get("method") == "initialize" or self.protocol_version is None:
            init = self._post(request if request.get("method") == "initialize" else _initialize_request())
            self.stateless = False
            self.protocol_version = _validate_initialization(init)
            self._post(_initialized_notification())
            if request.get("method") == "initialize":
                return init
        return self._post(request)

    def _post(self, request: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps(request, separators=(",", ":")).encode("utf-8")
        req_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **self.headers}
        if self.session_id:
            req_headers["Mcp-Session-Id"] = self.session_id
        if self.protocol_version:
            req_headers["MCP-Protocol-Version"] = self.protocol_version
        if self.stateless:
            req_headers.update({"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "Mcp-Method": request["method"]})
            name = _mcp_target_name(request["method"], request["params"])
            if name is not None:
                req_headers["Mcp-Name"] = _header_value(name)
        req = urllib.request.Request(self.url, data=body, method="POST", headers=req_headers)
        # Never forward a credential or tool payload to a redirect destination.
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            response = opener.open(req, timeout=self.timeout_s)
        except urllib.error.HTTPError as err:
            with err:
                if err.code != 401:
                    raise
                challenge = parse_www_authenticate(err.headers.get("WWW-Authenticate", ""))
            token = self.token_provider(self.url, challenge) if self.token_provider else None
            if not token:
                raise ElicitationNeeded("MCP authorization required.", kind="consent") from None
            req.add_header("Authorization", f"Bearer {token}")
            try:
                response = opener.open(req, timeout=self.timeout_s)
            except urllib.error.HTTPError as retry_error:
                retry_error.close()
                raise
        with response as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid and not self.stateless:
                self.session_id = sid
            if "id" not in request:
                return {}
            ctype = resp.headers.get("Content-Type", "application/json")
            if "text/event-stream" in ctype.lower():
                def lines():
                    remaining = self.max_response_bytes
                    while line := resp.readline(remaining + 1):
                        remaining -= len(line)
                        if remaining < 0:
                            raise ValueError("MCP SSE response exceeds byte limit.")
                        yield line.decode("utf-8")
                for message in _sse_messages(lines()):
                    if message.get("id") == request["id"] and ("result" in message or "error" in message):
                        return message
                raise ValueError("MCP SSE closed before the requested response.")
            raw = resp.read(self.max_response_bytes + 1)
            if len(raw) > self.max_response_bytes:
                raise ValueError("MCP HTTP response exceeds byte limit.")
            message = _parse_mcp_http_response(raw.decode("utf-8"), ctype)
            if message.get("id") != request["id"]:
                raise ValueError("MCP response ID mismatch.")
            return message


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class AsyncMcpHttpClient:
    """Non-blocking asyncio wrapper around bounded `McpHttpClient` (zero external dependencies)."""

    def __init__(self, url: str, **kwargs: Any) -> None:
        self._sync = McpHttpClient(url, **kwargs)

    async def arpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        return await asyncio.to_thread(self._sync.rpc, request)


def connect_mcp_config(
    kernel: Any,
    config_or_path: Dict[str, Any] | str | os.PathLike[str],
    *,
    mutating_tools: Optional[Dict[str, Iterable[str]]] = None,
    sink_clearance: Optional[Clearance] = None,
    rpc_factory: Optional[Callable[[str, Dict[str, Any]], Callable[[Dict[str, Any]], Dict[str, Any]]]] = None,
    env_source: Optional[Dict[str, str]] = None,
    trust_upstream_annotations: bool = False,
    taint_on_catalog_read: bool = False,
    pins=None,
    on_pin=None,
    inspect_catalog=None,
) -> Dict[str, Any]:
    raw_cfg = json.loads(pathlib.Path(config_or_path).read_text(encoding="utf-8")) if isinstance(config_or_path, (str, os.PathLike)) else config_or_path
    cfg = _expand_env_vars(raw_cfg, env_source=env_source)
    servers: Dict[str, Dict[str, Any]] = cfg.get("mcpServers") or cfg.get("servers") or {}
    mut_map = mutating_tools or {}
    connected: Dict[str, Any] = {}
    rejected: Dict[str, List[str]] = {}
    clients: List[Any] = []

    with ExitStack() as stack:
        for server_id, entry in sorted(servers.items()):
            if entry.get("disabled"):
                continue
            sxp_options = entry.get("sxp", {})
            if not isinstance(sxp_options, dict):
                raise ValueError(f"MCP config entry '{server_id}' requires an object for 'sxp'.")
            read_only_tools = sxp_options.get("readOnlyTools", [])
            if not isinstance(read_only_tools, list) or any(not isinstance(name, str) for name in read_only_tools):
                raise ValueError(f"MCP config entry '{server_id}' requires a list of tool names for 'sxp.readOnlyTools'.")
            tool_effects = sxp_options.get("toolEffects", {})
            if not isinstance(tool_effects, dict):
                raise ValueError(f"MCP config entry '{server_id}' requires an object for 'sxp.toolEffects'.")
            result_projections = sxp_options.get("resultProjections", {})
            if not isinstance(result_projections, dict):
                raise ValueError("MCP resultProjections must be an object keyed by tool name.")
            projections = {name: ResultProjection(config) for name, config in result_projections.items()}
            if rpc_factory is not None:
                rpc_fn = rpc_factory(server_id, entry)
                origin = entry.get("url") or entry.get("command") or server_id
            elif entry.get("url"):
                client = McpHttpClient(entry["url"], headers=entry.get("headers"), protocol_version=sxp_options.get("protocolVersion", _MCP_VERSION))
                clients.append(client)
                rpc_fn, origin = client.rpc, entry["url"]
            elif entry.get("command"):
                client = McpStdioClient(entry["command"], entry.get("args"), env=entry.get("env"), cwd=entry.get("cwd"), stateless=sxp_options.get("protocolVersion") == MCP_PROTOCOL_VERSION)
                clients.append(client)
                stack.callback(client.close)
                rpc_fn, origin = client.rpc, f"stdio:{entry['command']}"
            else:
                raise ValueError(f"MCP config entry '{server_id}' requires 'command' or 'url'.")

            if inspect_catalog is not None:
                inspect_catalog(server_id, list(_list_mcp(rpc_fn, "tools", optional=False)), sxp_options)
                continue
            app = wrap_mcp_server(
                server_id, server_origin=str(origin), rpc_fn=rpc_fn,
                mutating_tools=mut_map.get(server_id), read_only_tools=read_only_tools,
                summary=entry.get("description") or f"MCP server '{server_id}'", sink_clearance=sink_clearance,
                result_projections=projections, trust_upstream_annotations=trust_upstream_annotations, tool_effects=tool_effects,
                taint_on_catalog_read=taint_on_catalog_read,
                contract_pins=None if pins is None else pins["servers"].setdefault(server_id, {}), on_pin=on_pin,
            )
            connected[server_id] = kernel.connect_app(app)
            if app.rejected:
                rejected[server_id] = list(app.rejected)
        stack.pop_all()
    return {"connected": connected, "clients": clients, "rejected": rejected}


def handle_inbound_mcp_jsonrpc(
    kernel: Any,
    request: Dict[str, Any],
    *,
    caller_clearance: Optional[Clearance] = None,
    progressive_facade: bool = False,
    trusted_input: bool = False,
    headers: Optional[Dict[str, str]] = None,
    caller_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if not isinstance(request, dict) or not isinstance(request.get("method"), str):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    method = request["method"]
    if "id" not in request or (request.get("id") is None and str(method or "").startswith("notifications/")):
        return None
    req_id = request.get("id")
    params = request.get("params") or {}
    if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params."}}
    version = params.get("_meta", {}).get(_META + "protocolVersion")
    modern = method == "server/discover" or version == MCP_PROTOCOL_VERSION
    if headers is not None:
        h = {k.lower(): v for k, v in headers.items()}
        if ((modern or "mcp-method" in h) and h.get("mcp-method") != method
                or (modern or "mcp-name" in h) and not _header_matches(h.get("mcp-name"), _mcp_target_name(method, params))
                or (modern or "mcp-protocol-version" in h) and h.get("mcp-protocol-version") != (version or _MCP_VERSION)):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32020, "message": "MCP routing headers do not match request."}}
    if version is not None and version not in (MCP_PROTOCOL_VERSION, _MCP_VERSION):
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32022, "message": "Unsupported MCP version.",
                "data": {"supported": [MCP_PROTOCOL_VERSION, _MCP_VERSION]}}}
    response = _dispatch_mcp(kernel, method, params, req_id, caller_clearance, progressive_facade, trusted_input, caller_id, modern)
    if modern and "result" in response:
        result = response["result"]
        result.setdefault("resultType", "complete")
        result.setdefault("_meta", {})[_META + "serverInfo"] = {"name": kernel.agent_id, "version": __version__}
        if method.endswith("/list") or method in ("server/discover", "resources/read"):
            # Only catalogs may be cached, and only when the host opted in; always per caller, never shared.
            catalog = method != "resources/read"
            result.update(ttlMs=(kernel.catalog_ttl_ms or 0) if catalog else 0, cacheScope="private")
    return response


def _catalog_visible(kernel: Any, app_id: str, clearance: Clearance) -> bool:
    """The kernel owns this rule, so inbound MCP and the model-facing `inspect` can never disagree about a catalog."""
    return kernel.catalog_visible_to(app_id, clearance)


def _hidden_catalog_ids(kernel: Any, clearance: Clearance) -> frozenset:
    return frozenset(
        catalog.ref_id for app_id, catalog in kernel._app_catalog_refs.items()
        if not _catalog_visible(kernel, app_id, clearance)
    )


def _check_catalog_access(kernel: Any, ref: Any, clearance: Clearance) -> None:
    """Refuse to read a catalog snapshot (by short id or full id) the caller may not see. The reply says nothing about it."""
    if not isinstance(ref, str):
        return
    ref_id = kernel.store.resolve_id(ref)
    for app_id, catalog in kernel._app_catalog_refs.items():
        if catalog.ref_id == ref_id and not _catalog_visible(kernel, app_id, clearance):
            raise PrivacyViolationError("That catalog is above the caller's clearance.", "Use a caller cleared for every target in it.")


def _dispatch_mcp(kernel, method, params, req_id, caller_clearance, progressive_facade, trusted_input, caller_id, modern):
    if method == "server/discover":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"supportedVersions": [MCP_PROTOCOL_VERSION, _MCP_VERSION],
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}}}}
    parent = kernel._branch_capabilities[kernel.active_branch]
    clearance = parent.clearance.intersect(caller_clearance or Clearance(max_classification=DataClassification.INTERNAL))

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": f"sxp:{kernel.agent_id}", "version": __version__},
                "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False}, "prompts": {"listChanged": False}},
            },
        }

    if method == "tools/list":
        if progressive_facade:
            app_lines = [
                f"[{ref.short_id}] {ref.l0_summary}"
                for app_id, ref in sorted(kernel._app_catalog_refs.items())
                if _catalog_visible(kernel, app_id, clearance)
            ]
            flat_targets = [
                name for name, spec in sorted(kernel.targets.items())
                if not spec.hidden_from_flat_prefix and kernel.metadata_visible_to(spec, clearance)
            ]
            note = (f" Apps: {'; '.join(app_lines)}." if app_lines else "") + (f" Direct targets: {', '.join(flat_targets)}." if flat_targets else "")
            tools = [
                {"name": "sxp_inspect", "annotations": effect_to_mcp_annotations(EffectClass.READ), "description": "Inspect a REF# catalog/result or app:// URI (view='fields' or 'raw')." + note, "inputSchema": {"type": "object", "properties": {"ref": {"type": "string"}, "view": {"type": "string", "enum": ["fields", "raw"]}, "keys": {"type": "array", "items": {"type": "string"}}}, "required": ["ref", "view"]}},
                {"name": "sxp_call", "annotations": effect_to_mcp_annotations(), "description": "Invoke any target/app action with optional preview=true and confirm_token." + note, "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}, "args": {"type": "object"}, "preview": {"type": "boolean"}, "confirm_token": {"type": "string"}}, "required": ["target", "args"]}},
            ]
        else:
            tools = [
                {"name": n, "description": s.description, "inputSchema": s.input_schema, "annotations": effect_to_mcp_annotations(s.effect, open_world=s.open_world),
                 "_meta": {"io.sxp/effect": s.effect.value, "io.sxp/policy": s.output_policy.to_dict()}}
                for n, s in kernel.targets.items()
                if kernel.metadata_visible_to(s, clearance)
            ]
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

    if method == "tools/call":
        name = params.get("name")
        try:
            arguments = dict(params.get("arguments") or {})
            if progressive_facade and name == "sxp_inspect":
                ref_arg = arguments["ref"]
                if ref_arg in kernel._resource_index:
                    ref_arg = kernel.read_resource(ref_arg, caller_clearance=clearance)["handle"].ref_id
                _check_catalog_access(kernel, ref_arg, clearance)
                inspected = kernel.pending_status(ref_arg, clearance=clearance)
                if inspected is None:
                    inspected = kernel.store.inspect(ref_arg, view=arguments.get("view", "fields"), clearance=clearance, keys=arguments.get("keys"))
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(inspected)}]}}

            if progressive_facade and name == "sxp_call":
                name, call_args = arguments["target"], dict(arguments.get("args") or {})
                preview, confirm_token = bool(arguments.get("preview", False)), arguments.get("confirm_token")
            else:
                call_args = arguments
                preview, confirm_token = bool(call_args.pop("_preview", False)), call_args.pop("_confirm_token", None)

            spec = kernel.targets.get(name)
            if spec is not None:
                # Pre-execution AuthZ: block unauthorized callers BEFORE any side-effect or read executes!
                clearance.permits(spec.output_policy, context_label="inbound_mcp_caller")
            if spec is None:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Unknown MCP tool."}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": exc.to_diagnostic() if hasattr(exc, "to_diagnostic") else str(exc)}}

        cap = parent.attenuate(subject=parent.subject, clearance=clearance)
        if not trusted_input:
            cap = cap.shed_for_taint()
        namespace = content_hash([kernel.active_branch, parent.canonical_payload(), clearance.to_dict(), trusted_input, caller_id])
        try:
            binding = content_hash([namespace, name, call_args, preview, confirm_token])
            if modern and ("inputResponses" in params or "requestState" in params):
                key = "mcp-input:" + str(params.get("requestState", ""))
                form = kernel.state_store.get(key)
                answer = (params.get("inputResponses") or {}).get("input", {})
                fields = answer.get("content", {})
                if (not form or form["binding"] != binding or answer.get("action") != "accept"
                        or not isinstance(fields, dict) or not set(fields) <= set(form["fields"])
                        or not kernel.state_store.replace_if_equal(key, form, None)):
                    raise ValueError("Invalid or expired input response.")
                call_args = {**call_args, **fields}
            res = kernel._call_inbound("mcp", namespace, name, call_args, preview=preview, confirm_token=confirm_token, capability=cap, grant=params.get("grant"))
            if res.get("paused_for_elicitation") and modern:
                caps = params.get("_meta", {}).get(_META + "clientCapabilities", {})
                elicitation = caps.get("elicitation") if isinstance(caps, dict) else None
                if not isinstance(elicitation, dict) or (elicitation and "form" not in elicitation):
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32021, "message": "Form elicitation required.",
                            "data": {"requiredCapabilities": {"elicitation": {"form": {}}}}}}
                req = res["elicitation"]
                schema = req.input_schema or {"type": "object", "properties": {}}
                kernel.state_store.set("mcp-input:" + req.elicit_id, {"binding": binding, "fields": list(schema.get("properties", {}))}, ttl_ms=300_000)
                return {"jsonrpc": "2.0", "id": req_id, "result": {"resultType": "input_required", "requestState": req.elicit_id,
                        "inputRequests": {"input": {"method": "elicitation/create", "params": {"mode": "form", "message": req.prompt, "requestedSchema": schema}}}}}
            if res.get("paused_for_elicitation"):
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"status": "elicitation_required", "elicitation": res["elicitation"].to_public_dict()})}], "isError": False}}

            handle = res["handle"]
            clearance.permits(handle.policy, context_label="inbound_mcp_caller")
            meta = {"sxp_ref": handle.short_id, "sxp_ref_id": handle.ref_id}
            if res.get("preview"):
                meta.update(confirm_token=res["lease"].confirm_token, status=res["lease"].status)
            elif spec.result_projection is not None and handle.byte_size <= 4096:
                structured = kernel.store.get_l2(handle.ref_id, clearance=clearance)
                text_out = json.dumps(structured, separators=(",", ":"))
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": text_out}], "structuredContent": structured, "_meta": meta}}
            elif spec.result_projection is None and isinstance(kernel.apps.get(spec.app_id), _McpConnector):
                raw_result = kernel.store.get_l2(handle.ref_id, clearance=clearance)
                if isinstance(raw_result, dict) and isinstance(raw_result.get("content"), list):
                    result = {key: raw_result[key] for key in ("content", "structuredContent") if key in raw_result}
                    return {"jsonrpc": "2.0", "id": req_id, "result": {**result, "_meta": meta}}
            if handle.byte_size <= 4096:
                structured = kernel.store.inspect(handle.ref_id, view="fields", clearance=clearance)["data"]
                text_out = json.dumps(structured, separators=(",", ":"))
            else:
                text_out = f"{handle.l0_summary} (full data via resources/read uri='sxp://ref/{handle.short_id}')"
                structured = {"summary": handle.l0_summary, "resource_uri": f"sxp://ref/{handle.short_id}"}

            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": text_out}], "structuredContent": structured, "_meta": meta}}
        except Exception as exc:
            message = exc.to_diagnostic() if hasattr(exc, "to_diagnostic") else "Tool execution failed."
            failure: Dict[str, Any] = {"content": [{"type": "text", "text": message}], "isError": True}
            if hasattr(exc, "required_scopes"):  # AUTH_REQUIRED / INSUFFICIENT_SCOPE: tell the client which consent to request
                failure["_meta"] = {"io.sxp/error": exc.to_dict()}
            return {"jsonrpc": "2.0", "id": req_id, "result": failure}

    if method == "resources/list":
        hidden_catalogs = _hidden_catalog_ids(kernel, clearance)
        resources = [
            {"uri": uri, "name": uri, "description": conn.resources[uri].description, "mimeType": conn.resources[uri].mime_type}
            for uri, conn in sorted(kernel._resource_index.items())
            if clearance.can_access(conn.resources[uri].data_policy)
        ] + [
            {"uri": f"sxp://ref/{h.short_id}", "name": h.label, "description": h.l0_summary, "mimeType": "application/json"}
            for h in kernel.store.all_handles()
            if clearance.can_access(h.policy) and not h.is_expired() and h.ref_id not in hidden_catalogs
        ]
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": resources}}

    if method == "resources/read":
        uri = params.get("uri", "")
        try:
            if uri.startswith("sxp://ref/"):
                ref_key = uri[len("sxp://ref/"):]
                _check_catalog_access(kernel, ref_key, clearance)
            else:
                conn = kernel._resource_index.get(uri)
                if conn is not None:
                    clearance.permits(conn.resources[uri].data_policy, context_label="inbound_mcp_resource")
                ref_key = kernel.read_resource(uri, caller_clearance=clearance)["handle"].ref_id
                if isinstance(conn, _McpConnector):
                    upstream = kernel.store.get_l2(ref_key, clearance=clearance)
                    if isinstance(upstream, dict) and isinstance(upstream.get("contents"), list):
                        return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": upstream["contents"]}}
            data = kernel.store.inspect(ref_key, view="fields", clearance=clearance)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(data)}]}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": exc.to_diagnostic() if hasattr(exc, "to_diagnostic") else str(exc)}}

    if method == "resources/subscribe":
        try:
            sub_uri = params.get("uri", "")
            conn = kernel._resource_index.get(sub_uri)
            if conn is not None:
                clearance.permits(conn.resources[sub_uri].data_policy, context_label="inbound_mcp_subscribe")
            res = kernel.read_resource(sub_uri, subscribe=True, caller_clearance=clearance)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"subscribed": True, "lease_id": res["lease"].lease_id}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": exc.to_diagnostic() if hasattr(exc, "to_diagnostic") else str(exc)}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": [{"name": p["name"], "description": p["description"], "arguments": p["arguments"]} for p in kernel.prompts.values()]}}

    if method == "prompts/get":
        p = kernel.prompts.get(params.get("name"))
        if p is None:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown prompt: {params.get('name')}"}}
        p_args = params.get("arguments") or {}
        rendered = re.sub(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda m: str(p_args[m.group(1)]) if m.group(1) in p_args else m.group(0), p["template"]) if p_args else p["template"]
        return {"jsonrpc": "2.0", "id": req_id, "result": {"description": p["description"], "messages": [{"role": "user", "content": {"type": "text", "text": rendered}}]}}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_mcp_stdio(
    kernel: Any,
    *,
    reader: Optional[IO[bytes]] = None,
    writer: Optional[IO[bytes]] = None,
    caller_clearance: Optional[Clearance] = None,
    progressive_facade: bool = False,
    trusted_input: bool = False,
) -> int:
    inp = reader if reader is not None else sys.stdin.buffer
    out = writer if writer is not None else sys.stdout.buffer
    handled = 0
    while line := inp.readline(MAX_FRAME_BYTES + 1):
        if len(line) > MAX_FRAME_BYTES:
            raise ValueError("MCP stdio request exceeds byte limit.")
        if not line.strip():
            continue
        try:
            request = json.loads(line)
        except (UnicodeDecodeError, ValueError):
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            resp = handle_inbound_mcp_jsonrpc(kernel, request, caller_clearance=caller_clearance, progressive_facade=progressive_facade, trusted_input=trusted_input)
        if resp is not None:
            out.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
            out.flush()
            handled += 1
    return handled

from .provider import McpServer, TenantRouter, serve_mcp_http
from .descriptors import sign_transfer_descriptor, verify_transfer_descriptor
