"""Lightweight Causal DAG with O(descendants) adjacency index for instant lease invalidation."""
from __future__ import annotations
from dataclasses import dataclass, field
from functools import wraps
from threading import RLock
from typing import Any, Dict, List, Optional, Set
from .canonical import content_hash
from .types import now_ms


@dataclass(slots=True)
class CausalNode:
    node_id: str
    parents: List[str]
    branch: str
    kind: str
    summary: str
    ref_ids: List[str] = field(default_factory=list)
    tainted: bool = False
    created_at_ms: int = field(default_factory=now_ms)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def merkle_hash(self) -> str:
        return content_hash(
            {
                "parents": self.parents,
                "branch": self.branch,
                "kind": self.kind,
                "summary": self.summary,
                "ref_ids": self.ref_ids,
                "tainted": self.tainted,
                "created_at_ms": self.created_at_ms,
                "metadata": self.metadata,
            }
        )


def _dag_locked(method):
    @wraps(method)
    def locked(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return locked


class CausalDAG:
    def __init__(self, *, max_nodes: Optional[int] = None) -> None:
        self.nodes: Dict[str, CausalNode] = {}
        self._children: Dict[str, List[str]] = {}
        self.branches: Dict[str, Optional[str]] = {"main": None}
        self.branch_taint: Dict[str, bool] = {"main": False}
        self._seq: int = 0
        self.max_nodes = max_nodes
        self._lock = RLock()

    @_dag_locked
    def append(
        self,
        *,
        branch: str,
        kind: str,
        summary: str,
        ref_ids: Optional[List[str]] = None,
        tainted: bool = False,
        extra_parents: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        merkle: bool = False,
    ) -> CausalNode:
        parents: List[str] = []
        head = self.branches.get(branch)
        if head is not None:
            parents.append(head)
        if extra_parents:
            for p in extra_parents:
                if p not in parents:
                    parents.append(p)

        effective_taint = tainted or self.branch_taint.get(branch, False)
        self._seq += 1
        node = CausalNode(
            node_id="",
            parents=parents,
            branch=branch,
            kind=kind,
            summary=summary,
            ref_ids=list(ref_ids or []),
            tainted=effective_taint,
            metadata=dict(metadata or {}),
        )
        node.node_id = node.merkle_hash() if merkle else f"n{self._seq}"
        self.nodes[node.node_id] = node
        for p in parents:
            self._children.setdefault(p, []).append(node.node_id)
        self.branches[branch] = node.node_id
        self.branch_taint[branch] = effective_taint

        if self.max_nodes is not None and len(self.nodes) > self.max_nodes:
            oldest = next(iter(self.nodes))
            removed = self.nodes.pop(oldest)
            self._children.pop(oldest, None)
            for parent in removed.parents:
                children = self._children.get(parent)
                if children and oldest in children:
                    children.remove(oldest)
                    if not children:
                        del self._children[parent]
        return node

    @_dag_locked
    def fork(self, from_branch: str, new_branch: str, reason: str = "") -> CausalNode:
        if from_branch not in self.branches:
            raise KeyError(f"Unknown branch: {from_branch}")
        self.branches[new_branch] = self.branches[from_branch]
        self.branch_taint[new_branch] = self.branch_taint.get(from_branch, False)
        return self.append(branch=new_branch, kind="fork", summary=reason or f"Forked {new_branch} from {from_branch}")

    @_dag_locked
    def merge(self, source_branch: str, target_branch: str, summary: str = "") -> CausalNode:
        src_head = self.branches.get(source_branch)
        if src_head is None:
            raise KeyError(f"Branch '{source_branch}' has no commits to merge.")
        src_tainted = self.branch_taint.get(source_branch, False)
        return self.append(
            branch=target_branch,
            kind="merge",
            summary=summary or f"Merged {source_branch} into {target_branch}",
            tainted=src_tainted,
            extra_parents=[src_head],
        )

    @_dag_locked
    def descendants(self, node_id: str) -> Set[str]:
        """O(descendants) graph traversal via adjacency list."""
        affected: Set[str] = {node_id}
        stack = [node_id]
        while stack:
            cur = stack.pop()
            for child in self._children.get(cur, ()):
                if child not in affected:
                    affected.add(child)
                    stack.append(child)
        return affected
