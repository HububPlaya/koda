"""
koda.reviewer.ai_call
──────────────────────
AI backend invocation, retry logic, and response parsing.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Any

from koda.finding import Finding, VALID_SEVERITIES

log = logging.getLogger(__name__)

def call_ai(
    system: str,
    user: str,
    model: str | None = None,
    retries: int = 3,
) -> str:
    """
    Call the AI backend with retry and exponential backoff.
    Returns raw response string. Raises on permanent failure.
    """
    from koda import config as cfg           # noqa: PLC0415
    from koda.routing import get_router      # noqa: PLC0415

    active_model = model or cfg.get().model or None

    # Use request-scoped AIContext if available (API server path)
    try:
        from koda.context import _current_context  # noqa: PLC0415
        ctx = _current_context.get()
        return ctx.ask_sync(system, user)
    except (LookupError, ImportError):
        pass

    # Fall back to global backend with retry + rate limiting
    import koda.ai as _ai                          # noqa: PLC0415
    from koda.backends.base import BackendError    # noqa: PLC0415
    from koda.rate_limiter import get_limiter      # noqa: PLC0415

    # Offline mode: skip AI calls entirely
    import os as _os2
    if _os2.environ.get("KODA_NO_AI") == "1":
        log.debug("KODA_NO_AI set — skipping AI call")
        return "[]"  # empty findings — static analysis already ran

    limiter  = get_limiter()
    last_exc: Exception = RuntimeError("No attempts made")
    for attempt in range(retries):
        try:
            backend = _ai.get_backend()
            with limiter.acquire():
                return backend.ask(system=system, user=user, timeout=60)
        except BackendError as exc:
            last_exc = exc
            if attempt < retries - 1:
                wait = 2 ** attempt
                log.warning("AI call failed (attempt %d/%d), retrying in %ds: %s",
                            attempt + 1, retries, wait, exc)
                time.sleep(wait)

    raise last_exc


# ── Stage 7: parse response ──────────────────────────────────────────────────

def parse_ai_response(
    raw: str,
    filepath: str,
    n_static_issues: int = 0,
) -> list[Finding]:
    """
    Parse AI JSON response into Finding list.
    Validates the response for possible injection before trusting it.
    Never raises — malformed responses return empty list.
    """
    from koda.prompt_safety import validate_response  # noqa: PLC0415

    is_valid, reason = validate_response(raw, n_static_issues, filepath)
    if not is_valid:
        log.warning("Rejecting AI response: %s", reason)
        return []

    # Parse JSON — handle common AI formatting issues
    text = raw.strip()
    if not text:
        return []

    data = None
    # Try direct parse
    if text.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            pass

    # Extract JSON array from prose wrapper
    if data is None:
        start, end = text.find("["), text.rfind("]") + 1
        if start != -1 and end > start:
            try:
                data = json.loads(text[start:end])
            except json.JSONDecodeError:
                pass

    if not isinstance(data, list):
        log.debug("AI response not a JSON array: %s", text[:100])
        return []

    return [
        Finding.from_ai_response(item, filepath=filepath, source="ai")
        for item in data
        if isinstance(item, dict)
    ]