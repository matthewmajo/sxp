"""Route a host's registered tool calls through the existing SXP kernel."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from ..apps import AppActionSpec, AppConnector
from ..kernel import AgentKernel, TargetSpec
from ..policy import ResultProjection
from ..privacy import DataPolicy
from ..store import RefHandle
from ..types import SXPError, StateDriftError, TaintLevel


class ToolHostAdapter:
    """Configure connectors at setup and return host-facing outcomes for model tool calls."""

    def __init__(self, kernel: AgentKernel) -> None:
        self.kernel = kernel
        self._registered: dict[str, TargetSpec] = {}

    def attach(
        self, *apps: AppConnector, result_projections: Mapping[str, ResultProjection] | None = None,
    ) -> None:
        """Set result and approval policies on the supplied connectors, then register them."""
        projections = result_projections or {}
        app_ids: set[str] = set()
        tools: dict[str, AppActionSpec] = {}
        for app in apps:
            if app.app_id in app_ids or app.app_id in self.kernel.apps:
                raise ValueError(f"App '{app.app_id}' is already registered.")
            app_ids.add(app.app_id)
            for action in app.actions.values():
                target = f"{app.app_id}.{action.name}"
                if target in tools or target in self.kernel.targets:
                    raise ValueError(f"Tool '{target}' is already registered.")
                tools[target] = action
        if projections.keys() - tools.keys():
            raise ValueError("Result projections must name tools being attached.")
        for name, projection in projections.items():
            if not isinstance(projection, ResultProjection):
                raise TypeError("Expected a compiled ResultProjection.")
            existing = tools[name].result_projection
            if existing is not None and existing is not projection:
                raise ValueError("This tool already has a result projection.")
        for name, action in tools.items():
            if action.effect.is_mutating and (name in projections or action.result_projection is not None):
                raise ValueError("Result projections require a read tool.")

        for app in apps:
            for action in app.actions.values():
                target = f"{app.app_id}.{action.name}"
                action.result_projection = projections.get(target, action.result_projection)
                if action.effect.is_mutating:
                    action.preview_requires_effect = True
                    action.requires_human_approval = True
            self.kernel.connect_app(app)
            for action in app.actions.values():
                target = f"{app.app_id}.{action.name}"
                self._registered[target] = self.kernel.targets[target]

    def _tool(self, target: str) -> TargetSpec | None:
        spec = self._registered.get(target)
        return spec if self.kernel.targets.get(target) is spec else None

    def coverage(self, targets: Iterable[str]) -> dict[str, bool]:
        """Report targets currently registered through this adapter."""
        return {target: self._tool(target) is not None for target in targets}

    def _preview(self, target: str) -> bool:
        spec = self._tool(target)
        if spec is None:
            raise SXPError("UNKNOWN_TOOL", "Tool is outside this host adapter.")
        return spec.effect.is_mutating

    def _outcome(self, branch: str, result: dict[str, Any]) -> dict[str, Any]:
        if self.kernel.active_branch != branch:
            raise StateDriftError("Active branch changed during the host tool call.")
        if result["preview"]:
            return {"kind": "approval_required", "preview": result}
        if result.get("paused_for_elicitation"):
            return {"kind": "input_required", "elicitation": result["elicitation"]}
        inspected = self.kernel.inspect(result["handle"].ref_id, view="raw", for_model=True)
        return {"kind": "result", "data": inspected["data"], "ref_id": result["handle"].ref_id}

    def ingest_result(self, data: Any, *, policy: DataPolicy | None = None) -> RefHandle:
        """Store a result returned by a provider as untrusted data for host inspection."""
        return self.kernel.store.put(
            data, label="provider_result", taint=TaintLevel.UNTRUSTED_DATA,
            policy=policy if policy is not None else DataPolicy(ephemeral=True),
        )

    def invoke(self, target: str, args: dict[str, Any], *, scope: str | None = None) -> dict[str, Any]:
        """Read a tool result or ask the host to present a write for approval."""
        branch = self.kernel.active_branch
        result = self.kernel.call(target, args, scope=scope, preview=self._preview(target))
        return self._outcome(branch, result)

    async def ainvoke(self, target: str, args: dict[str, Any], *, scope: str | None = None) -> dict[str, Any]:
        """Await a read tool result or ask the host to present a write for approval."""
        branch = self.kernel.active_branch
        result = await self.kernel.acall(target, args, scope=scope, preview=self._preview(target))
        return self._outcome(branch, result)
