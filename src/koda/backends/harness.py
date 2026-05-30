"""
koda.backends.harness
──────────────────────
A fully deterministic, zero-network backend for testing, CI pipelines,
and offline demos.

Three modes:

1. Static  — always returns the same string.
2. Scripted — returns responses from a pre-loaded queue (FIFO).
3. Callable — delegates to a user-supplied function for full control.

All calls are recorded so tests can assert on what was sent.

Examples
--------
Static (smoke tests, always succeeds):
    backend = HarnessBackend(response="## Fix\\nUse a set instead of a list.")
    result = backend.ask("system", "user")
    assert result == "## Fix\\nUse a set instead of a list."

Scripted (ordered responses per tool):
    backend = HarnessBackend(responses=[
        '[{"severity":"critical","line":5,"title":"SQL injection","detail":"..."}]',
        "## Bottlenecks\\n1. sort() called in loop",
    ])
    review_result  = backend.ask("...", "review prompt")
    profile_result = backend.ask("...", "profile prompt")

Callable (full control, can inspect the prompt):
    def smart_mock(system: str, user: str, max_tokens: int) -> str:
        if "N+1" in user:
            return "Use selectinload."
        return "Looks good."

    backend = HarnessBackend(fn=smart_mock)

Assertions:
    assert backend.call_count == 2
    assert "my_function" in backend.calls[0].user
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Callable

from koda.backends.base import Backend, BackendError


@dataclass
class _Call:
    """Record of a single .ask() invocation."""
    system: str
    user: str
    max_tokens: int
    response: str


class HarnessBackend:
    """
    Test/CI harness backend — no network, fully deterministic.

    Parameters
    ----------
    response:
        Single static response returned for every call.
    responses:
        Ordered list of responses (popped FIFO). Raises BackendError
        when exhausted, so tests fail loudly rather than silently.
    fn:
        Callable(system, user, max_tokens) -> str for dynamic control.
        Takes priority over response/responses if supplied.
    """

    def __init__(
        self,
        response: str = "",
        responses: list[str] | None = None,
        fn: Callable[[str, str, int], str] | None = None,
    ) -> None:
        self._static   = response
        self._queue    = deque(responses or [])
        self._fn       = fn
        self.calls: list[_Call] = []

    # ── Public API ────────────────────────────────────────────────────────────

    def ask(self, system: str, user: str, max_tokens: int = 2048, timeout: int = 60) -> str:
        result = self._resolve(system, user, max_tokens)
        self.calls.append(_Call(system=system, user=user, max_tokens=max_tokens, response=result))
        return result

    # ── Convenience properties ────────────────────────────────────────────────

    @property
    def call_count(self) -> int:
        """Total number of .ask() calls made."""
        return len(self.calls)

    @property
    def last_call(self) -> _Call | None:
        """The most recent call record, or None if never called."""
        return self.calls[-1] if self.calls else None

    def reset(self) -> None:
        """Clear call history (useful for reusing a harness across test cases)."""
        self.calls.clear()

    # ── Internal ──────────────────────────────────────────────────────────────

    def _resolve(self, system: str, user: str, max_tokens: int) -> str:
        if self._fn is not None:
            try:
                return self._fn(system, user, max_tokens)
            except Exception as exc:
                raise BackendError("harness", f"fn() raised: {exc}", cause=exc) from exc

        if self._queue:
            return self._queue.popleft()

        if self._static:
            return self._static

        raise BackendError(
            "harness",
            "Response queue is exhausted and no static response was set. "
            "Add more entries to `responses=` or set a `response=` fallback.",
        )


assert isinstance(HarnessBackend(response="ok"), Backend)