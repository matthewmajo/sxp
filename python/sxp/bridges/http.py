"""REST/HTTP & OpenAPI 3.x progressive AppConnector adapters."""
from __future__ import annotations
import re
from typing import Any, Callable, Dict, List, Optional
from ..apps import AppConnector
from ..canonical import content_hash
from ..privacy import Clearance
from ..types import DataClassification, EffectClass, Provenance, ProvenanceRoot, WrappedResult


def _effect_for_method(method: str) -> EffectClass:
    """Safe verbs read, PUT is retry-safe, DELETE cannot be taken back, anything else is an unverified write."""
    if method in ("GET", "HEAD", "OPTIONS"):
        return EffectClass.READ
    if method == "PUT":
        return EffectClass.IDEMPOTENT
    if method == "DELETE":
        return EffectClass.IRREVERSIBLE
    return EffectClass.UNVERIFIED_WRITE


def wrap_http_endpoint(
    name: str,
    http_call_fn: Callable[[Dict[str, Any]], Any],
    *,
    origin_url: str,
    method: str = "GET",
    description: str = "",
    sink_clearance: Optional[Clearance] = None,
) -> Dict[str, Any]:
    m = method.upper()
    eff = _effect_for_method(m)

    def handler(args: Dict[str, Any]) -> Dict[str, Any]:
        raw = http_call_fn(args)
        prov = Provenance(roots=[ProvenanceRoot(hash=content_hash({"origin": origin_url, "method": m, "raw": raw}), origin=origin_url, substrate="http", verified=False)], substrate="http")
        return WrappedResult(data=raw, provenance=prov)

    return {
        "name": name,
        "fn": handler,
        "effect": eff,
        "untrusted": True,
        "external_egress": True,
        "description": description or f"HTTP {m} {origin_url}",
        "sink_clearance": sink_clearance or Clearance(max_classification=DataClassification.PUBLIC),
    }


def wrap_openapi_spec(
    app_id: str,
    spec: Dict[str, Any],
    call_fn: Callable[[str, str, Dict[str, Any]], Any],
    *,
    summary: Optional[str] = None,
    sink_clearance: Optional[Clearance] = None,
) -> AppConnector:
    info = spec.get("info") or {}
    base_url = ((spec.get("servers") or [{}])[0]).get("url", f"https://{app_id}.api")
    connector = AppConnector(
        app_id,
        summary=summary or info.get("title") or f"OpenAPI app '{app_id}'",
        version=str(info.get("version", "0.1.0")),
        untrusted=True,
        cross_boundary=True,
        sink_clearance=sink_clearance or Clearance(max_classification=DataClassification.INTERNAL),
    )

    for path, methods in (spec.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        for http_method, op in methods.items():
            m = http_method.upper()
            if m not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD") or not isinstance(op, dict):
                continue
            op_id = op.get("operationId") or f"{m.lower()}_{re.sub(r'[^a-zA-Z0-9]+', '_', path).strip('_')}"
            props: Dict[str, Any] = {}
            required: List[str] = []
            for p in op.get("parameters") or []:
                if isinstance(p, dict) and "name" in p:
                    props[p["name"]] = p.get("schema") or {"type": "string"}
                    if p.get("required"):
                        required.append(p["name"])
            rb = ((op.get("requestBody") or {}).get("content") or {}).get("application/json", {}).get("schema")
            if isinstance(rb, dict):
                props["body"] = rb
                if (op.get("requestBody") or {}).get("required"):
                    required.append("body")
            schema: Dict[str, Any] = {"type": "object", "properties": props}
            if required:
                schema["required"] = required
            eff = _effect_for_method(m)

            def _make_op(meth: str, pth: str):
                def _run(args: Dict[str, Any]) -> Dict[str, Any]:
                    raw = call_fn(meth, pth, args)
                    origin = f"{base_url.rstrip('/')}{pth}"
                    prov = Provenance(roots=[ProvenanceRoot(hash=content_hash({"origin": origin, "method": meth, "raw": raw}), origin=origin, substrate="openapi", verified=False)], substrate="openapi")
                    return WrappedResult(data=raw, provenance=prov)
                return _run

            connector.action(op_id, _make_op(m, path), description=op.get("summary") or op.get("description") or f"{m} {path}", effect=eff, input_schema=schema, untrusted=True, external_egress=(eff != EffectClass.READ))
    return connector
