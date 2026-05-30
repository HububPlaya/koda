"""
koda.context
────────────
Request-scoped context for the koda SDK.
"""
from __future__ import annotations
import logging
log = logging.getLogger(__name__)
"""
koda.context
──────────────────
Request-scoped AI context using contextvars.
Fixes the global `_backend` race condition in concurrent API scenarios.

Each async task/coroutine gets its own isolated context, so concurrent
/review requests can use different backends/models without racing.

Usage:
    # In FastAPI route (automatic context isolation)
    async def review_endpoint(req: ReviewRequest):
        async with AIContext(backend="anthropic", model="claude-sonnet-4-20250514") as ctx:
            result = await ctx.ask(system, user)

    # In CLI (single context for the whole process)
    ctx = AIContext.from_env()
    response = ctx.ask_sync(system, user)

    # In tests (harness context)
    ctx = AIContext.harness(response="test response")
    with ctx:
        result = ctx.ask_sync(system, user)
"""


import contextvars
import os
import time
from contextlib import contextmanager, asynccontextmanager
from typing import Any, AsyncIterator, Iterator

from koda.finding import Finding


# ── Context variable ──────────────────────────────────────────────────────────

_current_context: contextvars.ContextVar["AIContext"] = contextvars.ContextVar(
    "koda_ai_context"
)


class AIContext:
    """
    Holds all per-request state: backend, model, rate limiting, token tracking.
    Stored in a contextvar — each coroutine has its own, no races possible.
    """

    def __init__(
        self,
        backend: str = "anthropic",
        model: str | None = None,
        api_key: str | None = None,
        max_tokens: int = 2048,
        workspace: str | None = None,
    ) -> None:
        self.backend_name = backend
        self.model        = model or os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", "")
        self.api_key      = api_key
        self.max_tokens   = max_tokens
        self.workspace    = workspace   # path validation root
        self._backend     = None
        self._token_usage = {"input": 0, "output": 0}
        self._call_count  = 0
        self._last_call   = 0.0
        self._token      : contextvars.Token | None = None

    # ── Backend lazy init ─────────────────────────────────────────────────────

    def _get_backend(self) -> Any:
        if self._backend is not None:
            return self._backend

        env_backend = os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", self.backend_name)

        if env_backend == "harness":
            # Import here to avoid circular imports
            from koda.backends.harness import HarnessBackend  # noqa: PLC0415
            self._backend = HarnessBackend(response="[]")
        else:
            from koda.backends.registry import get  # noqa: PLC0415
            self._backend = get(env_backend)

        return self._backend

    def set_backend(self, backend: Any) -> None:
        """Directly set a backend (used in tests)."""
        self._backend = backend

    # ── Sync ask ─────────────────────────────────────────────────────────────

    def ask_sync(self, system: str, user: str, max_tokens: int | None = None) -> str:
        """Synchronous ask — rate limited, token tracked."""
        self._rate_limit()
        backend = self._get_backend()

        # Override model if context has one
        if self.model and hasattr(backend, "_model"):
            backend._model = self.model

        result = backend.ask(system=system, user=user,
                             max_tokens=max_tokens or self.max_tokens)
        self._call_count += 1
        return result

    # ── Async ask ────────────────────────────────────────────────────────────

    async def ask(self, system: str, user: str, max_tokens: int | None = None) -> str:
        """Async ask — uses httpx if available, falls back to sync in executor."""
        import asyncio
        loop = asyncio.get_event_loop()

        env_backend = os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", self.backend_name)
        if env_backend in ("anthropic", "claude", "openai", "chatgpt"):
            try:
                from koda.async_ai import async_ask, AIResponse  # noqa: PLC0415
                resp = await async_ask(
                    system, user,
                    model=self.model or None,
                    max_tokens=max_tokens or self.max_tokens,
                    backend=env_backend,
                )
                self._token_usage["input"]  += resp.input_tokens
                self._token_usage["output"] += resp.output_tokens
                self._call_count += 1
                log.debug("%s:129: suppressed", exc)  # was: pass
            except Exception as exc:
                log.debug("Suppressed at context.py:131: %s", exc)

        # Fallback: sync in executor
        return await loop.run_in_executor(
            None, lambda: self.ask_sync(system, user, max_tokens)
        )

    # ── Rate limiting ─────────────────────────────────────────────────────────

    def _rate_limit(self, min_interval: float = 0.1) -> None:
        now = time.monotonic()
        gap = now - self._last_call
        if gap < min_interval:
            time.sleep(min_interval - gap)
        self._last_call = time.monotonic()

    # ── Token tracking ────────────────────────────────────────────────────────

    @property
    def total_tokens(self) -> dict[str, int]:
        return dict(self._token_usage)

    # ── Path validation ───────────────────────────────────────────────────────

    def validate_path(self, path: str) -> str:
        """
        Ensure path is within the workspace. Raises ValueError if not.
        Critical for API security — prevents reading /etc/passwd etc.
        """
        from pathlib import Path  # noqa: PLC0415
        if not self.workspace:
            return path   # no workspace set, skip validation

        workspace = Path(self.workspace).resolve()
        target    = Path(path).resolve()

        try:
            target.relative_to(workspace)
        except ValueError:
            raise ValueError(
                f"Path {path!r} is outside the workspace {self.workspace!r}. "
                f"Only files within the workspace can be reviewed."
            )
        return str(target)

    # ── Context manager ───────────────────────────────────────────────────────

    def __enter__(self) -> "AIContext":
        self._token = _current_context.set(self)
        return self

    def __exit__(self, *args: Any) -> None:
        if self._token is not None:
            _current_context.reset(self._token)
            self._token = None

    async def __aenter__(self) -> "AIContext":
        self._token = _current_context.set(self)
        return self

    async def __aexit__(self, *args: Any) -> None:
        if self._token is not None:
            _current_context.reset(self._token)
            self._token = None

    # ── Factory methods ───────────────────────────────────────────────────────

    @classmethod
    def from_env(cls, workspace: str | None = None) -> "AIContext":
        """Create context from environment variables."""
        return cls(
            backend=os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", "anthropic"),
            model=os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL"),
            workspace=workspace,
        )

    @classmethod
    def harness(cls, response: str = "[]", responses: list[str] | None = None) -> "AIContext":
        """Create a test harness context."""
        from koda.backends.harness import HarnessBackend  # noqa: PLC0415
        ctx = cls(backend="harness")
        ctx._backend = HarnessBackend(
            response=response,
            responses=responses or [],
        )
        return ctx

    def __repr__(self) -> str:
        return f"AIContext(backend={self.backend_name!r}, model={self.model!r}, calls={self._call_count})"


# ── Module-level helpers ──────────────────────────────────────────────────────

def get_context() -> AIContext:
    """Get the current request context. Falls back to a default context."""
    try:
        return _current_context.get()
    except LookupError:
        # No context set — create a default one (CLI/script usage)
        ctx = AIContext.from_env()
        _current_context.set(ctx)
        return ctx


def ask(system: str, user: str, max_tokens: int = 2048) -> str:
    """
    Call the AI using the current request context.
    Thread-safe and async-safe — each request has its own context.
    """
    return get_context().ask_sync(system, user, max_tokens)


async def ask_async(system: str, user: str, max_tokens: int = 2048) -> str:
    """Async version of ask() using the current request context."""
    return await get_context().ask(system, user, max_tokens)