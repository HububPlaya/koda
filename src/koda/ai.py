"""
koda.ai
────────
AI backend access. The canonical entry point is AIContext (request-scoped).
This module provides the legacy global interface for backward compat
and for CLI usage where a single context exists for the whole process.

DO NOT use the global _backend in the API server — use AIContext instead.
"""

from __future__ import annotations

import logging
import os
from typing import Any

log = logging.getLogger(__name__)

# Global backend — only valid in single-process CLI usage.
# The API server uses AIContext (contextvars) instead.
_backend: Any = None


def get_backend() -> Any:
    global _backend
    if _backend is None:
        from koda.backends.registry import get  # noqa: PLC0415
        _backend = get((os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", "anthropic")))
    return _backend


def set_backend(backend: Any) -> None:
    global _backend
    _backend = backend


def ask(system: str, user: str, max_tokens: int = 2048) -> str:
    """
    Call the AI. Uses request-scoped AIContext if available (API server),
    otherwise falls back to the global backend (CLI).

    This function is safe to call from both contexts.
    """
    # Try request-scoped context first
    try:
        from koda.context import _current_context  # noqa: PLC0415
        ctx = _current_context.get()
        return ctx.ask_sync(system, user, max_tokens)
    except (LookupError, ImportError, AttributeError, TypeError):
        pass  # context not available — fall through to global backend

    # Fall back to global backend (CLI path)
    backend = get_backend()
    _timeout = int((os.environ.get("KODA_TIMEOUT") or os.environ.get("DEVAI_TIMEOUT", "60")))
    return backend.ask(system=system, user=user, max_tokens=max_tokens, timeout=_timeout)