"""Drop-in MCP guard proxy: MCP in, SXP rails, MCP out. Standard library only.

`McpGuardProxy` composes what already exists: `connect_mcp_config` mounts the servers of an `.mcp.json` behind an
`AgentKernel` (hard rails, taint, spend, data policy), and `handle_inbound_mcp_jsonrpc` serves that kernel to any MCP
client. The proxy adds only what a long-lived front door needs: one lock around the (single-threaded) kernel, frame
limits in both directions, a stdio loop, a Streamable HTTP endpoint, and a teardown that leaves nothing running.

One proxy is one security domain: every client it serves shares one kernel, so one taint state, one spend ledger and
one handle store. Run one proxy per agent session or tenant.
"""
from __future__ import annotations
import hmac
import ipaddress
import json
import os
import re
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, IO, Iterable, List, Optional
from ..kernel import AgentKernel
from ..privacy import Clearance
from ..security import Capability
from ..transport import MAX_FRAME_BYTES
from ..types import DataClassification, EffectClass, SXPError
from .pins import read_pins, tty_approval
from .mcp import connect_mcp_config, handle_inbound_mcp_jsonrpc

_HTTP_CALLER_ID = "mcp-http"


def _error(request_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class McpGuardProxy:
    """Serve an `AgentKernel` (typically the servers of an `.mcp.json`) to MCP clients over stdio or Streamable HTTP."""

    def __init__(
        self,
        kernel: AgentKernel,
        *,
        clients: Iterable[Any] = (),
        rejected: Optional[Dict[str, List[str]]] = None,
        caller_clearance: Optional[Clearance] = None,
        progressive_facade: bool = True,
        trusted_input: bool = False,
        max_frame_bytes: int = MAX_FRAME_BYTES,
    ) -> None:
        if type(max_frame_bytes) is not int or not 1 <= max_frame_bytes <= MAX_FRAME_BYTES:
            raise ValueError("Invalid frame limit.")
        self.kernel = kernel
        self.clients = list(clients)
        self.rejected = dict(rejected or {})
        self.caller_clearance = caller_clearance
        self.progressive_facade = progressive_facade
        self.trusted_input = trusted_input
        self.max_frame_bytes = max_frame_bytes
        self._lock = threading.Lock()  # the kernel is single threaded by design
        self._closed = False
        self._servers: List["McpGuardHttpServer"] = []

    @classmethod
    def from_config(
        cls,
        config: Any,
        *,
        max_effect: EffectClass = EffectClass.READ,
        clearance: Optional[Clearance] = None,
        rails: Optional[List[Any]] = None,
        mutating_tools: Optional[Dict[str, Iterable[str]]] = None,
        trust_upstream_annotations: bool = False,
        rpc_factory: Optional[Callable[[str, Dict[str, Any]], Callable[[Dict[str, Any]], Dict[str, Any]]]] = None,
        env_source: Optional[Dict[str, str]] = None,
        caller_clearance: Optional[Clearance] = None,
        progressive_facade: bool = True,
        trusted_input: bool = False,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        pins_path=None,
        **kernel_options: Any,
    ) -> "McpGuardProxy":
        """Mount every server of an `.mcp.json` (a path or a parsed object) behind a guarded kernel.

        The kernel may run at most `max_effect` (read by default) and keeps the default rails unless `rails` is given.
        Effects fail closed: a tool is an `unverified_write` unless the config pins it (`sxp.readOnlyTools` or
        `sxp.toolEffects`) or the host opts in with `trust_upstream_annotations=True`. A server's hints can only
        make a tool more dangerous, never less.
        """
        kernel = AgentKernel(
            agent_id="sxp-proxy",
            capability=Capability(
                subject="sxp-proxy", max_effect=max_effect,
                clearance=clearance or Clearance(max_classification=DataClassification.INTERNAL),
            ),
            rails=rails,
            **kernel_options,
        )
        mounted = connect_mcp_config(
            kernel, config, mutating_tools=mutating_tools, rpc_factory=rpc_factory, env_source=env_source,
            trust_upstream_annotations=trust_upstream_annotations, pins=read_pins(pins_path) if pins_path else None,
        )
        return cls(
            kernel, clients=mounted["clients"], rejected=mounted["rejected"], caller_clearance=caller_clearance,
            progressive_facade=progressive_facade, trusted_input=trusted_input, max_frame_bytes=max_frame_bytes,
        )

    def handle(
        self,
        message: Any,
        *,
        headers: Optional[Dict[str, str]] = None,
        caller_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Handle one JSON-RPC message (a parsed object, or a frame as bytes or str); None means no reply is due."""
        request = message
        if isinstance(message, (bytes, str)):
            raw = message.encode("utf-8") if isinstance(message, str) else message
            if len(raw.rstrip(b"\r\n")) > self.max_frame_bytes:
                return _error(None, -32600, "Request exceeds the frame limit.")
            try:
                request = json.loads(raw)
            except (ValueError, RecursionError):
                return _error(None, -32700, "Parse error")
        with self._lock:
            if self._closed:
                return _error(request.get("id") if isinstance(request, dict) else None, -32000, "The proxy is closed.")
            return handle_inbound_mcp_jsonrpc(
                self.kernel, request, caller_clearance=self.caller_clearance, progressive_facade=self.progressive_facade,
                trusted_input=self.trusted_input, headers=headers, caller_id=caller_id,
            )

    def frame(self, response: Dict[str, Any]) -> bytes:
        """Serialize a reply on one line; one that would exceed the frame limit becomes an error instead."""
        data = json.dumps(response, separators=(",", ":")).encode("utf-8")
        if len(data) > self.max_frame_bytes:
            data = json.dumps(_error(response.get("id"), -32603, "Response exceeds the frame limit."), separators=(",", ":")).encode("utf-8")
        return data

    def serve_stdio(self, reader: Optional[IO[bytes]] = None, writer: Optional[IO[bytes]] = None) -> int:
        """Newline-delimited JSON-RPC until the reader closes; returns the number of replies written."""
        inp = reader if reader is not None else sys.stdin.buffer
        out = writer if writer is not None else sys.stdout.buffer
        replies = 0
        while line := inp.readline(self.max_frame_bytes + 1):
            if len(line) > self.max_frame_bytes and not line.endswith(b"\n"):
                while (rest := inp.readline(65536)) and not rest.endswith(b"\n"):
                    pass  # discard the tail of an oversized line without buffering it
                response: Optional[Dict[str, Any]] = _error(None, -32600, "Request exceeds the frame limit.")
            elif not line.strip():
                continue
            else:
                response = self.handle(line)
            if response is not None:
                out.write(self.frame(response) + b"\n")
                out.flush()
                replies += 1
        return replies

    def serve_http(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        path: str = "/mcp",
        bearer_token: Optional[str] = None,
        allow_unauthenticated: bool = False,
        allowed_origins: Iterable[str] = (),
        allowed_hosts: Iterable[str] = (),
        timeout_s: float = 10.0,
    ) -> "McpGuardHttpServer":
        """Start a Streamable HTTP endpoint in the background. Requests must carry `bearer_token`.

        Loopback is not a credential: any local process can reach it, and this proxy holds the credentials of the
        servers behind it. Leaving the token out therefore needs `allow_unauthenticated=True`, and a non-loopback bind
        always needs a token and an explicit `allowed_hosts`.
        """
        server = McpGuardHttpServer(
            self, host=host, port=port, path=path, bearer_token=bearer_token, allow_unauthenticated=allow_unauthenticated,
            allowed_origins=tuple(allowed_origins), allowed_hosts=tuple(allowed_hosts), timeout_s=timeout_s,
        )
        self._servers.append(server)
        server.start_background()
        return server

    def close(self) -> None:
        """Stop serving, close every upstream connection, and cancel what is still pending. Safe to call twice."""
        if self._closed:
            return
        self._closed = True  # new requests are refused from here on
        for server in self._servers:
            server.close()
        for client in self.clients:  # first: this unblocks a call that is stuck on a hung upstream
            if hasattr(client, "close"):
                client.close()
        with self._lock:
            self.kernel.teardown()

    def __enter__(self) -> "McpGuardProxy":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class McpGuardHttpServer:
    """The Streamable HTTP front door of an `McpGuardProxy`: POST only, authenticated, origin checked, bounded."""

    def __init__(
        self,
        proxy: McpGuardProxy,
        *,
        host: str,
        port: int,
        path: str,
        bearer_token: Optional[str],
        allow_unauthenticated: bool,
        allowed_origins: tuple,
        allowed_hosts: tuple,
        timeout_s: float,
    ) -> None:
        delegated = getattr(proxy, "authenticates", False)
        if bearer_token == "" or (bearer_token is None and not allow_unauthenticated and not delegated):
            raise ValueError("Provide a bearer token or explicitly allow unauthenticated requests.")
        if not _is_loopback(host) and ((bearer_token is None and not delegated) or not allowed_hosts):
            raise ValueError("A non-loopback bind requires a bearer token and explicit allowed_hosts.")
        if not path.startswith("/") or any(ord(c) < 0x21 for c in path):
            raise ValueError("Invalid endpoint path.")
        self.proxy = proxy
        self.path = path
        self._token = None if bearer_token is None else f"Bearer {bearer_token}".encode("utf-8")
        self._origins = frozenset(allowed_origins)
        self._extra_hosts = frozenset(h.lower() for h in allowed_hosts)
        self._timeout_s = timeout_s
        self._thread: Optional[threading.Thread] = None
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            timeout = timeout_s  # bounds a client that stalls mid-request

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _reply(self, status: int, body: bytes = b"", content_type: str = "application/json", **headers: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                for name, value in headers.items():
                    self.send_header(name.replace("_", "-"), value)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            body_unread = True  # a refusal drains the body only while some of it is still on the wire

            def _refuse(self, status: int, reason: str, **headers: str) -> None:
                # Take a bounded amount of the unread body first: closing on unread data can reset the connection
                # and discard this reply before the client has read it. Never more than 64 KiB for an unvetted caller.
                if self.body_unread:
                    self.body_unread = False
                    try:
                        length = int(self.headers.get("Content-Length", "0"))
                        if length > 0:
                            self.rfile.read(min(length, 65536))
                    except (ValueError, OSError):
                        self.close_connection = True
                self._reply(status, json.dumps({"error": reason}).encode("utf-8"), **headers)

            def _not_allowed(self) -> None:
                self._refuse(405, "Method not allowed.", Allow="POST")

            do_GET = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _not_allowed

            def do_POST(self) -> None:
                try:
                    if urllib.parse.urlsplit(self.path).path != parent.path:
                        return self._refuse(404, "Not found.")
                    if self.headers.get("Host", "").lower() not in parent._hosts():  # DNS rebinding
                        return self._refuse(403, "Host not allowed.")
                    origin = self.headers.get("Origin")
                    if origin is not None and origin not in parent._origins:  # a browser page, not an MCP client
                        return self._refuse(403, "Origin not allowed.")
                    if parent._token is not None and not hmac.compare_digest(self.headers.get("Authorization", "").encode("utf-8"), parent._token):
                        metadata = getattr(parent.proxy, "resource_metadata", None)
                        challenge = f'Bearer resource_metadata="{metadata}"' if metadata else "Bearer"
                        return self._refuse(401, "Unauthorized.", WWW_Authenticate=challenge)
                    if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                        return self._refuse(415, "Content-Type must be application/json.")
                    if self.headers.get("Transfer-Encoding") is not None:
                        return self._refuse(411, "Content-Length is required.")
                    try:
                        length = int(self.headers.get("Content-Length", ""))
                    except ValueError:
                        return self._refuse(411, "Content-Length is required.")
                    if length < 1:
                        return self._refuse(400, "An empty request body.")
                    if length > parent.proxy.max_frame_bytes:
                        return self._refuse(413, "Request exceeds the frame limit.")
                    raw = self.rfile.read(length)
                    self.body_unread = False
                    if len(raw) != length:
                        return self._refuse(400, "Truncated request body.")
                    response = parent.proxy.handle(raw, headers=dict(self.headers.items()), caller_id=_HTTP_CALLER_ID)
                    if response is None:
                        return self._reply(202)
                    self._reply(200, parent.proxy.frame(response))
                except SXPError as exc:
                    if exc.code not in ("AUTH_REQUIRED", "INSUFFICIENT_SCOPE"):
                        return self._refuse(400, "Request refused.")
                    challenge = "Bearer"
                    metadata = getattr(parent.proxy, "resource_metadata", None)
                    scopes = [s for s in getattr(exc, "required_scopes", ()) if re.fullmatch(r"[A-Za-z0-9:._/-]+", s)]
                    attrs = []
                    if metadata:
                        attrs.append(f'resource_metadata="{metadata}"')
                    if scopes:
                        attrs.append('scope="' + " ".join(scopes) + '"')
                    if exc.code == "INSUFFICIENT_SCOPE":
                        attrs.append('error="insufficient_scope"')
                    self._refuse(401 if exc.code == "AUTH_REQUIRED" else 403, exc.code,
                                 WWW_Authenticate=challenge + (" " + ", ".join(attrs) if attrs else ""))
                except (TimeoutError, ConnectionError, OSError):
                    self.close_connection = True
                except Exception:
                    self._refuse(500, "Internal error.")

        self._httpd = ThreadingHTTPServer((host, port), _Handler)
        self._bound_host = host

    def _hosts(self) -> frozenset:
        """Host header values this endpoint answers to: loopback names and the bound address on its port, plus any
        `allowed_hosts` entry (a bare name also matches with the bound port; `name:port` matches as written)."""
        port = self._httpd.server_address[1]
        bound = f"[{self._bound_host}]" if ":" in self._bound_host else self._bound_host
        names = {f"{name}:{port}" for name in ("localhost", "127.0.0.1", "[::1]", bound)}
        for extra in self._extra_hosts:
            names.add(extra)
            if extra.endswith("]") or ":" not in extra:
                names.add(f"{extra}:{port}")
        return frozenset(names)

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}{self.path}"

    def start_background(self) -> str:
        if self._thread is None:
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
            self._thread.start()
        return self.url

    def close(self) -> None:
        if self._thread is not None:
            self._httpd.shutdown()
            self._thread.join(timeout=5)
            self._thread = None
        self._httpd.server_close()

    def __enter__(self) -> "McpGuardHttpServer":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def serve_cli(args: Any) -> int:
    """Entry point for `python3 -m sxp proxy`: serve the proxy over stdio, or over HTTP when `--http` is given."""
    token = os.environ.get(args.token_env) if args.token_env else None
    if args.token_env and not token:
        raise SystemExit(f"error: the environment variable {args.token_env} is not set or is empty.")
    try:
        with McpGuardProxy.from_config(
            args.config, max_effect=args.max_effect or EffectClass.READ, progressive_facade=not args.flat,
            pins_path=args.pins, on_approval=tty_approval if args.approve else None,
            trusted_input=args.trusted_input, trust_upstream_annotations=args.trust_upstream_annotations,
        ) as proxy:
            for where, names in proxy.rejected.items():
                print(f"sxp proxy: {where}: refused to expose {len(names)} item(s) with unsafe names", file=sys.stderr)
            if not args.http:
                proxy.serve_stdio()
                return 0
            host, _, port = args.http.rpartition(":")
            server = proxy.serve_http(
                host.strip("[]") or "127.0.0.1", int(port), path=args.path, bearer_token=token,
                allow_unauthenticated=args.allow_unauthenticated, allowed_origins=args.allowed_origin or (),
                allowed_hosts=args.allowed_host or (),
            )
            print(f"sxp proxy: serving MCP at {server.url}", file=sys.stderr)
            try:
                threading.Event().wait()
            except KeyboardInterrupt:
                return 0
    except (ValueError, OSError) as error:
        raise SystemExit(f"error: {error}") from None
    return 0
