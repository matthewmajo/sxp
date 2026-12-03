"""Direct MCP provider tools. All business handlers run through the tenant kernel."""
from collections import OrderedDict
from copy import deepcopy
import inspect
import json
import re
import secrets
import threading
import time
from types import UnionType
from typing import Any, Literal, Union, get_args, get_origin, get_type_hints
from ..canonical import canonical_json
from ..grants import micros
from ..kernel import AgentKernel
from ..privacy import Clearance, DataPolicy
from ..security import Capability
from ..types import (AuthRequiredError, DataClassification, EffectClass, NotCommittedError,
                     SXPError)
from .descriptors import PREVIEW, digest, sign, verify_signed
from ..transport import MAX_FRAME_BYTES


def _type_schema(hint):
    primitive = {str: "string", int: "integer", float: "number", bool: "boolean", type(None): "null"}
    if hint is Any:
        return {}
    if hint is inspect.Parameter.empty:
        return {"type": "string"}
    origin, items = get_origin(hint), get_args(hint)
    if hint in primitive:
        return {"type": primitive[hint]}
    if origin in (Union, UnionType):
        return {"anyOf": [_type_schema(item) for item in items]}
    if origin is Literal:
        return {"enum": list(items)}
    if hint is list or origin is list:
        return {"type": "array", **({"items": _type_schema(items[0])} if items else {})}
    if hint is dict or origin is dict:
        if items and items[0] is not str:
            raise TypeError("JSON object keys must be strings")
        return {"type": "object", **({"additionalProperties": _type_schema(items[1])} if items else {})}
    raise TypeError("Unsupported provider parameter annotation")


def _input_schema(fn):
    hints = get_type_hints(fn)
    props, required = {}, []
    for name, param in inspect.signature(fn).parameters.items():
        if param.kind not in (param.POSITIONAL_OR_KEYWORD, param.KEYWORD_ONLY):
            raise TypeError("Provider tools require named parameters")
        props[name] = _type_schema(hints.get(name, param.annotation))
        if param.default is inspect.Parameter.empty:
            required.append(name)
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


def _validate(args, schema):
    if not schema:
        return
    if "enum" in schema:
        if not any(canonical_json(args) == canonical_json(v) for v in schema["enum"]):
            raise NotCommittedError("Invalid enum value")
        return
    if "anyOf" in schema:
        for option in schema["anyOf"]:
            try:
                _validate(args, option)
                return
            except NotCommittedError:
                continue
        raise NotCommittedError("Invalid union value")
    kinds = {"null": type(None), "object": dict, "array": list, "string": str, "integer": int, "number": (int, float), "boolean": bool}
    kind = schema.get("type")
    if kind not in kinds or not isinstance(args, kinds[kind]) or (kind in ("integer", "number") and isinstance(args, bool)):
        raise NotCommittedError("Invalid tool input type")
    if kind == "object":
        props = schema.get("properties", {})
        if set(schema.get("required", ())) - args.keys() or (schema.get("additionalProperties") is False and args.keys() - props.keys()):
            raise NotCommittedError("Missing or unexpected tool argument")
        for name in args.keys() & props.keys():
            _validate(args[name], props[name])
        if isinstance(schema.get("additionalProperties"), dict):
            for name in args.keys() - props.keys():
                _validate(args[name], schema["additionalProperties"])
    if kind == "array" and "items" in schema:
        for value in args:
            _validate(value, schema["items"])


def _ref_ids(kernel, value):
    if isinstance(value, dict):
        return {k: _ref_ids(kernel, v) for k, v in value.items()}
    if isinstance(value, list):
        return [_ref_ids(kernel, v) for v in value]
    if isinstance(value, str) and value.startswith(("REF#", "sxp-ref://")):
        handle = kernel.store.get_handle(value.removeprefix("sxp-ref://"))
        if handle is None or handle.is_expired():
            raise SXPError("UNKNOWN_REF", "Unknown reference")
        return handle.ref_id
    return value


class McpServer:
    def __init__(self, kernel=None, *, signing_key=None, max_spend_usd=0, ttl_ms=0,
                 alg="hmac-sha256", kid="default", allowed_algs=("hmac-sha256",), key_ring=None):
        self.kernel = kernel or AgentKernel(capability=Capability(max_effect=EffectClass.IRREVERSIBLE,
            clearance=Clearance(max_classification=DataClassification.INTERNAL)))
        if (alg != "hmac-sha256" or not isinstance(allowed_algs, (tuple, list, set, frozenset))
                or alg not in allowed_algs or not isinstance(kid, str) or not kid):
            raise ValueError("Invalid signing algorithm or key ID")
        self.alg, self.kid, self.allowed_algs = alg, kid, tuple(allowed_algs)
        if key_ring is None:
            key_ring = {kid: secrets.token_bytes(32) if signing_key is None else signing_key}
        self.key_ring = dict(key_ring)
        self.signing_key = self.key_ring.get(kid)
        if not isinstance(self.signing_key, bytes) or len(self.signing_key) < 32:
            raise ValueError("Active signing key must contain at least 32 bytes")
        self.ceiling = micros(max_spend_usd)
        self.ttl_ms = ttl_ms
        self._tools = {}

    def tool(self, *, effect="unverified_write", open_world=None, redact_fields=(), policy=None,
             accepts_ref=False, validate=None, preview=None, sink_clearance=None, quote=None):
        effect = EffectClass("unverified_write" if effect == "write" else effect)
        output = DataPolicy(classification=DataClassification(policy or ("confidential" if redact_fields else "internal")),
                            pii_fields=tuple(redact_fields)) if not isinstance(policy, DataPolicy) else policy.merge_watermark(DataPolicy(pii_fields=tuple(redact_fields)))
        def register(fn):
            name = fn.__name__
            if name in self._tools:
                raise ValueError("Duplicate MCP tool")
            schema = _input_schema(fn)
            def run(args):
                _validate(args, schema)
                try:
                    inspect.signature(fn).bind(**args)
                    if validate and validate(deepcopy(args)) is False:
                        raise ValueError("rejected")
                except Exception:
                    raise NotCommittedError("Input failed provider validation") from None
                return fn(**args)
            self.kernel.register_tool(name, run, effect=effect, input_schema=schema, description=inspect.getdoc(fn) or "",
                output_policy=output, retain_for_pipe=bool(output.pii_fields), accepts_ref=accepts_ref, open_world=open_world, sink_clearance=sink_clearance)
            self._tools[name] = (quote or (lambda _: 0), preview)
            return fn
        return register

    def dispatch(self, request, *, principal, tenant="local", headers=None):
        from .mcp import effect_to_mcp_annotations, handle_inbound_mcp_jsonrpc
        if not principal:
            raise AuthRequiredError("Authenticated subject required")
        method, params = request.get("method"), request.get("params", {})
        if "id" not in request:
            return None
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        routing = {k.lower(): v for k, v in (headers or {}).items()}
        if routing.get("mcp-method", method) != method or routing.get("mcp-name", params.get("name")) != params.get("name"):
            raise SXPError("ROUTING_MISMATCH", "MCP routing headers disagree")
        if method == "tools/list":
            tools = []
            for name in sorted(self._tools):
                spec = self.kernel.targets[name]
                if not self.kernel.metadata_visible_to(spec, self.kernel.capability.clearance):
                    continue
                tools.append({"name": name, "description": spec.description, "inputSchema": spec.input_schema,
                              "annotations": effect_to_mcp_annotations(spec.effect, open_world=spec.open_world)})
            return {**reply, "result": {"tools": tools, "cacheScope": "private", "ttlMs": self.ttl_ms}}
        if method in ("server/discover", "initialize", "ping"):
            return handle_inbound_mcp_jsonrpc(self.kernel, request)
        if method != "tools/call" or params.get("name") not in self._tools:
            raise SXPError("UNKNOWN_TARGET", "Unknown method or tool")
        name, args = params["name"], params.get("arguments", {})
        if not isinstance(args, dict):
            raise NotCommittedError("Expected object arguments")
        spec = self.kernel.targets[name]
        if not self.kernel.metadata_visible_to(spec, self.kernel.capability.clearance):
            raise SXPError("UNKNOWN_TARGET", "Unknown tool")
        if routing.get("sxp-effect", spec.effect.value) != spec.effect.value:
            raise SXPError("ROUTING_MISMATCH", "Effect header disagrees")
        grant = params.get("grant")
        quote_fn, summarize = self._tools[name]
        amount = quote_fn(deepcopy(args))
        cost = micros(amount)
        if grant is not None and self.kernel.grant_verifier is None:
            raise SXPError("INVALID_GRANT", "No verifier configured")
        bounds = self.kernel.grant_verifier(grant) if grant is not None else None
        fields = dict(grant_id=bounds.grant_id if bounds else None, principal=principal, tool=name,
                      args_sha256=digest("sxp-args-v1", args=args), quoted_cost_usd=amount)
        resume = "requestState" in params or "inputResponses" in params
        confirm = None
        idem = None
        receipt_id = None
        if resume or spec.effect.is_mutating or (bounds and cost > bounds.preview_micros):
            # Re-run preflight on the committing instance before consuming the portable lease.
            preview = self.kernel.call(name, args, preview=True, grant=grant, quoted_cost_usd=amount)
            confirm = preview["lease"].confirm_token
            try:
                summary = str(summarize(deepcopy(args)))[:512] if summarize else preview["lease"].impact_summary
                binding = digest("sxp-preview-binding-v1", tenant=tenant, grant=grant, state=preview["lease"].state_hash,
                                 effect=spec.effect.value, schema=spec.input_schema, policy=spec.output_policy.to_dict(), summary=summary,
                                 inputs=_ref_ids(self.kernel, args) if spec.accepts_ref else args)
                if not resume:
                    lease = sign(self.signing_key, PREVIEW, {**fields, "lease_id": secrets.token_hex(16),
                        "idempotency_key": secrets.token_hex(16), "exp": int(time.time()) + 60}, alg=self.alg, kid=self.kid)
                    self.kernel.state_store.set("mrtr:" + lease["lease_id"], binding, ttl_ms=60_000)
                    form = {"mode": "form", "message": f"Approve {name} for USD {amount}? {summary}"[:768],
                            "requestedSchema": {"type": "object", "properties": {}}}
                    return {**reply, "result": {"resultType": "input_required", "inputRequests": {
                        "approval": {"method": "elicitation/create", "params": form}}, "requestState": lease}}
                lease = verify_signed(None, PREVIEW, params.get("requestState"),
                                      allowed_algs=self.allowed_algs, key_ring=self.key_ring)
                if (any(lease[k] != v for k, v in fields.items()) or params.get("inputResponses") not in (
                        {"approval": {"action": "accept"}}, {"approval": {"action": "accept", "content": {}}})
                        or not self.kernel.state_store.replace_if_equal("mrtr:" + lease["lease_id"], binding, None)):
                    raise SXPError("INVALID_PREVIEW", "Invalid, changed or consumed preview")
                self.kernel.approve_preview(confirm)
                idem = lease["idempotency_key"]
                receipt_id = lease["lease_id"]
            finally:
                if idem is None:
                    self.kernel.reject_preview(confirm)
        ledger = "provider-micros:" + tenant
        try:
            result = self.kernel.call(name, args, grant=grant, confirm_token=confirm, idempotency_key=idem,
                                      quoted_cost_usd=amount, _provider_hold=(ledger, cost, self.ceiling, bool(receipt_id)))
        finally:
            if confirm and self.kernel.effects._load_lease(confirm) is not None:
                self.kernel.reject_preview(confirm)
        handle = result["handle"]
        return {**reply, "result": {"content": [{"type": "text", "text": "sxp-ref://" + handle.ref_id}],
                                     "structuredContent": {"ref": handle.ref_id}}}


class TenantRouter:
    """Each authenticated security context owns one kernel. Eviction waits for dispatch to finish."""
    def __init__(self, authenticate, kernel_factory, max_active_tenants=64):
        if type(max_active_tenants) is not int or max_active_tenants < 1:
            raise ValueError("Invalid tenant capacity")
        self.authenticate, self.factory = authenticate, kernel_factory
        self.capacity, self.pool, self.lock = max_active_tenants, OrderedDict(), threading.RLock()

    def run(self, headers, dispatch):
        identity = self.authenticate(headers)
        if not isinstance(identity, dict) or not all(isinstance(identity.get(k), str) and identity[k] for k in ("tenant_id", "subject")) or "capabilities" not in identity:
            raise AuthRequiredError("Verified identity required")
        key = canonical_json([identity[k] for k in ("tenant_id", "subject", "capabilities")])
        with self.lock:
            if key not in self.pool:
                value = self.factory(identity)
                if len(self.pool) == self.capacity:
                    _, old = self.pool.popitem(last=False)
                    getattr(old, "kernel", old).teardown()
                self.pool[key] = value
            self.pool.move_to_end(key)
            return dispatch(self.pool[key], identity)

    def teardown(self):
        with self.lock:
            for value in self.pool.values():
                getattr(value, "kernel", value).teardown()
            self.pool.clear()


def serve_mcp_http(server, *, host="127.0.0.1", port=0, resource_metadata=None, max_frame_bytes=MAX_FRAME_BYTES, **options):
    from .mcp_proxy import McpGuardProxy
    class ProviderProxy(McpGuardProxy):
        def handle(self, message, *, headers=None, caller_id=None):
            try:
                request = json.loads(message) if isinstance(message, (bytes, str)) else message
                if not isinstance(request, dict):
                    raise ValueError("Expected a request object")
                with self._lock:
                    if isinstance(server, TenantRouter):
                        return server.run(headers or {}, lambda app, ident: app.dispatch(request,
                            principal=ident["subject"], tenant=ident["tenant_id"], headers=headers))
                    return server.dispatch(request, principal="endpoint", headers=headers)
            except SXPError as exc:
                if exc.code in ("AUTH_REQUIRED", "INSUFFICIENT_SCOPE"):
                    raise
                return {"jsonrpc": "2.0", "id": request.get("id"), "error": {"code": -32000, "message": exc.code,
                        "data": {"receipt": getattr(exc, "receipt", None)}}}
            except (TypeError, ValueError, KeyError):
                return {"jsonrpc": "2.0", "id": None, "error": {"code": -32602, "message": "Invalid request"}}
    proxy = ProviderProxy(server.kernel if isinstance(server, McpServer) else server, max_frame_bytes=max_frame_bytes)
    if resource_metadata and not re.fullmatch(r'https://[^"\\\s]+', resource_metadata):
        raise ValueError("Expected an HTTPS resource metadata URL")
    proxy.resource_metadata = resource_metadata
    proxy.authenticates = isinstance(server, TenantRouter)
    return proxy.serve_http(host, port, **options)
