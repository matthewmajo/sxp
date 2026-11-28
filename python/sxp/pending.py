"""Pending `REF#` handles: bounded background execution for long-running read tools.

A worker only produces an outcome. Everything that touches the kernel (DAG, audit log, taint, branch
policy, store, spend) happens later, on the owner's thread, when the outcome is pulled. The kernel
therefore stays single-threaded and needs no event bus.
"""
from __future__ import annotations

import asyncio
import inspect as py_inspect
import math
import threading
from typing import Any, Callable, Dict, Optional, Tuple

from .privacy import DataPolicy
from .types import now_ms

RUNNING, COMPLETED, FAILED, CANCELLED = "running", "completed", "failed", "cancelled"


class PendingCancelled(asyncio.CancelledError):
    """Raised inside a tool's `progress` callback once its handle has been cancelled."""


async def _await(awaitable: Any) -> Any:
    return await awaitable


class PendingCall:
    """Lifecycle record for one `REF#N` that has no result yet. Only the owner thread changes `status`."""

    __slots__ = (
        "short_id", "target", "subject", "branch", "policy", "ctx", "status", "progress", "error_code",
        "created_at_ms", "_lock", "_outcome", "_cancel", "_task",
    )

    def __init__(self, short_id: str, target: str, subject: str, branch: str, policy: DataPolicy, ctx: Any) -> None:
        self.short_id = short_id
        self.target = target
        self.subject = subject
        self.branch = branch
        self.policy = policy
        self.ctx = ctx
        self.status = RUNNING
        self.progress: Optional[float] = None
        self.error_code: Optional[str] = None
        self.created_at_ms = now_ms()
        self._lock = threading.Lock()
        self._outcome: Optional[Tuple[bool, Any]] = None
        self._cancel = threading.Event()
        self._task: Optional[asyncio.Future] = None

    # Worker side -------------------------------------------------------------------------------

    def report_progress(self, value: Any) -> None:
        """Handed to a tool as `progress`. Numbers only: free text would be an unscreened string in a model-visible view."""
        if self._cancel.is_set():
            raise PendingCancelled()
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError("progress must be a finite number between 0 and 1.")
        with self._lock:
            self.progress = round(min(1.0, max(0.0, float(value))), 4)

    def finish(self, ok: bool, value: Any) -> None:
        with self._lock:
            # A cancelled or settled call has already released its result, so a late one is dropped here.
            if self.status == RUNNING and self._outcome is None:
                self._outcome = (ok, value)

    # Owner side --------------------------------------------------------------------------------

    @property
    def outcome(self) -> Optional[Tuple[bool, Any]]:
        with self._lock:
            return self._outcome

    def request_cancel(self) -> None:
        self._cancel.set()
        task = self._task
        if task is not None and not task.done():
            task.get_loop().call_soon_threadsafe(task.cancel)

    def end(self, status: str, error_code: Optional[str] = None) -> None:
        """Move to a terminal state and release the captured call and any late result."""
        with self._lock:
            self.status = status
            self.error_code = error_code
            self._outcome = None
        self.ctx = None
        self._task = None

    def view(self) -> Dict[str, Any]:
        """Model-visible status. It carries no tool output: only the target name, a number and a code."""
        out: Dict[str, Any] = {"ref": self.short_id, "view": "status", "status": self.status, "label": self.target}
        with self._lock:
            if self.status == RUNNING and self.progress is not None:
                out["progress"] = self.progress
            if self.status == FAILED:
                out["error_code"] = self.error_code
        return out


def start_thread(rec: PendingCall, fn: Callable[..., Any], args: Dict[str, Any], kwargs: Dict[str, Any]) -> None:
    def run() -> None:
        try:
            result = fn(args, **kwargs)
            if py_inspect.isawaitable(result):
                result = asyncio.run(_await(result))
            rec.finish(True, result)
        except BaseException as exc:  # noqa: BLE001 - the outcome is reported, never swallowed
            rec.finish(False, exc)

    threading.Thread(target=run, name=f"sxp-pending-{rec.short_id}", daemon=True).start()


def start_task(rec: PendingCall, coroutine: Any) -> None:
    task = asyncio.get_running_loop().create_task(coroutine)
    rec._task = task

    def done(finished: "asyncio.Future[Any]") -> None:
        if finished.cancelled():
            rec.finish(False, PendingCancelled())
        elif finished.exception() is not None:
            rec.finish(False, finished.exception())
        else:
            rec.finish(True, finished.result())

    task.add_done_callback(done)
