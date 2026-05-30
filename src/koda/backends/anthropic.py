"""
koda.backends.anthropic
────────────────────────
Backend implementation for Anthropic's Claude API.

Configuration (env vars):
    ANTHROPIC_API_KEY   required
    KODA_MODEL         optional, default: claude-sonnet-4-20250514
"""

from __future__ import annotations

import os

from koda.backends.base import Backend, BackendError

DEFAULT_MODEL = "claude-sonnet-4-20250514"


class AnthropicBackend:
    """
    Calls the Anthropic Messages API.

    The SDK client is created lazily on first use so importing this module
    never fails even if `anthropic` isn't installed (the error surfaces only
    when .ask() is actually called, with a clear message).
    """

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
    ) -> None:
        self._api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        self._model = model or os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", DEFAULT_MODEL)
        self._client = None  # lazy init

    def _get_client(self):  # type: ignore[return]
        if self._client is None:
            try:
                import anthropic  # noqa: PLC0415
            except ImportError as exc:
                raise BackendError(
                    "anthropic",
                    "The 'anthropic' package is not installed. "
                    "Run: pip install anthropic",
                    cause=exc,
                ) from exc

            if not self._api_key:
                raise BackendError(
                    "anthropic",
                    "API key not found. Set ANTHROPIC_API_KEY or pass api_key= to AnthropicBackend().",
                )

            self._client = anthropic.Anthropic(api_key=self._api_key)
        return self._client

    def ask(self, system: str, user: str, max_tokens: int = 2048, timeout: int = 60) -> str:
        try:
            client = self._get_client()
            message = client.messages.create(
                model=self._model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
            return message.content[0].text.strip()
        except BackendError:
            raise
        except Exception as exc:
            raise BackendError("anthropic", str(exc), cause=exc) from exc


# Confirm structural compliance at import time (caught by mypy + runtime)
assert isinstance(AnthropicBackend(), Backend)