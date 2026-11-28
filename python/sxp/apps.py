"""Native Agent-to-App Connector primitives with progressive discovery."""
from __future__ import annotations
from dataclasses import dataclass, field
import inspect as _py_inspect
from typing import Any, Callable, Dict, List, Optional
from .canonical import content_hash
from .policy import ResultProjection
from .privacy import DEFAULT_CLEARANCE, DEFAULT_POLICY, Clearance, DataPolicy, FieldRule
from .types import DataClassification, EffectClass, Provenance, ProvenanceRoot

_PY_TYPE_TO_JSON: Dict[Any, str] = {
    str: "string",
    int: "integer",
    float: "number",
    bool: "boolean",
    dict: "object",
    list: "array",
}


def _schema_from_callable(fn: Callable[..., Any]) -> Dict[str, Any]:
    sig = _py_inspect.signature(fn)
    props: Dict[str, Any] = {}
    required: List[str] = []
    for pname, param in sig.parameters.items():
        if pname == "credential" or (pname == "args" and len(sig.parameters) <= 2 and param.annotation is _py_inspect.Parameter.empty):
            continue
        ann = param.annotation
        jtype = _PY_TYPE_TO_JSON.get(ann, "string")
        if isinstance(ann, str):
            low = ann.lower()
            if "int" in low:
                jtype = "integer"
            elif "float" in low:
                jtype = "number"
            elif "bool" in low:
                jtype = "boolean"
            elif "list" in low or "sequence" in low:
                jtype = "array"
            elif "dict" in low or "mapping" in low:
                jtype = "object"
        props[pname] = {"type": jtype}
        if param.default is _py_inspect.Parameter.empty:
            required.append(pname)
    schema: Dict[str, Any] = {"type": "object", "properties": props}
    if required:
        schema["required"] = required
    return schema


class ElicitationNeeded(Exception):
    def __init__(
        self,
        prompt: str,
        *,
        kind: str = "input",
        input_schema: Optional[Dict[str, Any]] = None,
        field_rules: Optional[Dict[str, FieldRule]] = None,
    ) -> None:
        super().__init__(prompt)
        self.prompt = prompt
        self.kind = kind
        self.input_schema = input_schema or {}
        self.field_rules = field_rules or {}


@dataclass(slots=True)
class AppActionSpec:
    name: str
    fn: Callable[..., Any]
    description: str = ""
    effect: EffectClass = EffectClass.READ
    input_schema: Dict[str, Any] = field(default_factory=lambda: {"type": "object"})
    untrusted: bool = True
    external_egress: bool = False
    requires_human_approval: bool = False
    required_scopes: List[str] = field(default_factory=list)
    sink_clearance: Clearance = field(default_factory=lambda: DEFAULT_CLEARANCE)
    output_policy: DataPolicy = field(default_factory=lambda: DEFAULT_POLICY)
    metadata_policy: Optional[DataPolicy] = None
    state_snapshot_fn: Optional[Callable[[Dict[str, Any]], Any]] = None
    preview_summary_fn: Optional[Callable[[Dict[str, Any], Any], str]] = None
    undo_factory: Optional[Callable[[Dict[str, Any], Any], Callable[[], Any]]] = None
    result_projection: Optional[ResultProjection] = None
    preview_requires_effect: bool = False

    @property
    def supports_preview(self) -> bool:
        return self.state_snapshot_fn is not None or self.effect.is_mutating


@dataclass(slots=True)
class AppResourceSpec:
    uri: str
    read_fn: Callable[[], Any]
    description: str = ""
    mime_type: str = "application/json"
    untrusted: bool = True
    subscribable: bool = True
    required_scopes: List[str] = field(default_factory=list)
    data_policy: DataPolicy = field(default_factory=lambda: DEFAULT_POLICY)


class AppConnector:
    def __init__(
        self,
        app_id: str,
        *,
        summary: str = "",
        version: str = "0.1.0",
        untrusted: bool = True,
        cross_boundary: bool = True,
        sink_clearance: Optional[Clearance] = None,
        default_data_policy: Optional[DataPolicy] = None,
        taint_on_catalog_read: bool = False,
    ) -> None:
        self.app_id = app_id
        # Opt in for a server whose tool descriptions must be treated as untrusted data when the model reads them.
        self.taint_on_catalog_read = bool(taint_on_catalog_read)
        self.summary = summary or f"SXP app '{app_id}'"
        self.version = version
        self.untrusted = untrusted
        self.cross_boundary = cross_boundary
        self.sink_clearance = sink_clearance or DEFAULT_CLEARANCE
        self.default_data_policy = default_data_policy or DEFAULT_POLICY
        self.actions: Dict[str, AppActionSpec] = {}
        self.resources: Dict[str, AppResourceSpec] = {}
        self._resource_observers: List[Callable[[str, Any], None]] = []

    def action(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        description: str = "",
        effect: EffectClass = EffectClass.READ,
        input_schema: Optional[Dict[str, Any]] = None,
        untrusted: Optional[bool] = None,
        external_egress: Optional[bool] = None,
        requires_human_approval: bool = False,
        required_scopes: Optional[List[str]] = None,
        sink_clearance: Optional[Clearance] = None,
        output_policy: Optional[DataPolicy] = None,
        metadata_policy: Optional[DataPolicy] = None,
        state_snapshot_fn: Optional[Callable[[Dict[str, Any]], Any]] = None,
        preview_summary_fn: Optional[Callable[[Dict[str, Any], Any], str]] = None,
        undo_factory: Optional[Callable[[Dict[str, Any], Any], Callable[[], Any]]] = None,
        result_projection: Optional[ResultProjection] = None,
        preview_requires_effect: bool = False,
    ) -> AppActionSpec:
        if result_projection is not None and not isinstance(result_projection, ResultProjection):
            raise TypeError("Expected a compiled ResultProjection.")
        spec = AppActionSpec(
            name=name,
            fn=fn,
            description=description,
            effect=effect,
            input_schema=input_schema or {"type": "object"},
            untrusted=self.untrusted if untrusted is None else untrusted,
            external_egress=effect.is_mutating if external_egress is None else external_egress,
            requires_human_approval=requires_human_approval,
            required_scopes=list(required_scopes or []),
            sink_clearance=sink_clearance or self.sink_clearance,
            output_policy=output_policy or self.default_data_policy,
            metadata_policy=metadata_policy,
            state_snapshot_fn=state_snapshot_fn,
            preview_summary_fn=preview_summary_fn,
            undo_factory=undo_factory,
            result_projection=result_projection,
            preview_requires_effect=preview_requires_effect,
        )
        self.actions[name] = spec
        return spec

    def tool(self, name: Optional[str] = None, **kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """FastMCP-style zero-dependency decorator inferring name, docstring, and JSON Schema."""
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            sig = _py_inspect.signature(fn)
            has_cred = "credential" in sig.parameters
            non_cred = [p for p in sig.parameters if p != "credential"]
            if non_cred == ["args"]:
                wrapped = fn
            else:
                def wrapped(args: Dict[str, Any], credential: Any = None) -> Any:
                    return fn(**args, credential=credential) if has_cred else fn(**args)
            doc = (_py_inspect.getdoc(fn) or "").splitlines()[0] if _py_inspect.getdoc(fn) else ""
            kwargs.setdefault("description", doc)
            kwargs.setdefault("input_schema", _schema_from_callable(fn))
            self.action(name or fn.__name__, wrapped, **kwargs)
            return fn
        return decorator

    def resource(
        self,
        uri: str,
        read_fn: Callable[[], Any],
        *,
        description: str = "",
        mime_type: str = "application/json",
        untrusted: Optional[bool] = None,
        subscribable: bool = True,
        required_scopes: Optional[List[str]] = None,
        data_policy: Optional[DataPolicy] = None,
    ) -> AppResourceSpec:
        spec = AppResourceSpec(
            uri=uri,
            read_fn=read_fn,
            description=description,
            mime_type=mime_type,
            untrusted=self.untrusted if untrusted is None else untrusted,
            subscribable=subscribable,
            required_scopes=list(required_scopes or []),
            data_policy=data_policy or self.default_data_policy,
        )
        self.resources[uri] = spec
        return spec

    def uri(self, resource_uri: str, **kwargs: Any) -> Callable[[Callable[[], Any]], Callable[[], Any]]:
        def decorator(read_fn: Callable[[], Any]) -> Callable[[], Any]:
            doc = (_py_inspect.getdoc(read_fn) or "").splitlines()[0] if _py_inspect.getdoc(read_fn) else ""
            kwargs.setdefault("description", doc)
            self.resource(resource_uri, read_fn, **kwargs)
            return read_fn
        return decorator

    def max_effect(self) -> EffectClass:
        return EffectClass.READ if not self.actions else max((a.effect for a in self.actions.values()), key=lambda e: e.rank)

    def l0_catalog_summary(self) -> str:
        scopes = sorted({s for a in self.actions.values() for s in a.required_scopes} | {s for r in self.resources.values() for s in r.required_scopes})
        scope_txt = f" | scopes: {', '.join(scopes)}" if scopes else ""
        return f"app:{self.app_id} v{self.version} ({len(self.actions)} actions, {len(self.resources)} resources | max_effect: {self.max_effect().value}{scope_txt}) — {self.summary}"

    def manifest_l1(self) -> Dict[str, Any]:
        actions = []
        for action in sorted(self.actions.values(), key=lambda item: item.name):
            entry = {
                "target": f"{self.app_id}.{action.name}",
                "effect": action.effect.value,
                "supports_preview": action.supports_preview,
                "requires_human_approval": action.requires_human_approval,
                "required_scopes": action.required_scopes,
                "description": action.description,
            }
            required = action.input_schema.get("required")
            if isinstance(required, list) and required and all(isinstance(name, str) for name in required):
                entry["required_args"] = list(required)
            actions.append(entry)
        return {
            "app_id": self.app_id,
            "version": self.version,
            "summary": self.summary,
            "max_effect": self.max_effect().value,
            "actions": actions,
            "resources": [
                {"uri": r.uri, "mime_type": r.mime_type, "subscribable": r.subscribable, "description": r.description}
                for r in sorted(self.resources.values(), key=lambda x: x.uri)
            ],
        }

    def manifest_l2(self) -> Dict[str, Any]:
        return {
            "app_id": self.app_id,
            "version": self.version,
            "summary": self.summary,
            "max_effect": self.max_effect().value,
            "actions": {
                f"{self.app_id}.{a.name}": {"effect": a.effect.value, "supports_preview": a.supports_preview, "requires_human_approval": a.requires_human_approval, "required_scopes": a.required_scopes, "description": a.description, "input_schema": a.input_schema}
                for a in sorted(self.actions.values(), key=lambda x: x.name)
            },
            "resources": {
                r.uri: {"mime_type": r.mime_type, "subscribable": r.subscribable, "required_scopes": r.required_scopes, "description": r.description}
                for r in sorted(self.resources.values(), key=lambda x: x.uri)
            },
        }

    def on_resource_changed(self, listener: Callable[[str, Any], None]) -> None:
        self._resource_observers.append(listener)

    def notify_resource_changed(self, uri: str, new_value: Any) -> None:
        for fn in self._resource_observers:
            fn(uri, new_value)

    def resource_provenance(self, uri: str, data: Any) -> Provenance:
        return Provenance(
            roots=[ProvenanceRoot(hash=content_hash({"app": self.app_id, "uri": uri, "data": data}), origin=uri, substrate=f"app:{self.app_id}", verified=not self.untrusted)],
            substrate=f"app:{self.app_id}",
        )

    def serve_mcp_stdio(
        self,
        *,
        rails: Optional[List[Any]] = None,
        progressive_facade: bool = False,
        caller_clearance: Optional[Clearance] = None,
        trusted_input: bool = False,
        max_effect: EffectClass = EffectClass.READ,
        reader: Optional[Any] = None,
        writer: Optional[Any] = None,
    ) -> int:
        from .bridges.mcp import serve_mcp_stdio as _serve
        from .kernel import AgentKernel
        from .security import Capability

        capability = Capability(subject=self.app_id, max_effect=max_effect, clearance=Clearance(max_classification=DataClassification.INTERNAL))
        kernel = AgentKernel(agent_id=self.app_id, rails=rails, capability=capability)
        kernel.connect_app(self)
        return _serve(kernel, reader=reader, writer=writer, caller_clearance=caller_clearance, progressive_facade=progressive_facade, trusted_input=trusted_input)
