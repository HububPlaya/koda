"""
koda.backends.openai
─────────────────────
Backend implementation for OpenAI's Chat Completions API.
Also compatible with any OpenAI-spec endpoint (Azure OpenAI, Together AI,
Groq, Mistral, etc.) via the `base_url` parameter.

Configuration (env vars):
    OPENAI_API_KEY      required (unless using a keyless endpoint)
    KODA_MODEL         optional, default: gpt-4o
    OPENAI_BASE_URL     optional, override for Azure / compatible endpoints
"""

from __future__ import annotations

import os

from koda.backends.base import Backend, BackendError

DEFAULT_MODEL = "gpt-4o"


class OpenAIBackend:
    """
    Calls the OpenAI Chat Completions API (or any compatible endpoint).

    Examples
    --------
    Standard OpenAI:
        backend = OpenAIBackend()

    Azure OpenAI:
        backend = OpenAIBackend(
            base_url="https://myresource.openai.azure.com/",
            api_key=os.environ["AZURE_OPENAI_KEY"],
            model="gpt-4o",
        )

    Groq (OpenAI-compatible):
        backend = OpenAIBackend(
            base_url="https://api.groq.com/openai/v1",
            api_key=os.environ["GROQ_API_KEY"],
            model="llama3-70b-8192",
        )

    Together AI:
        backend = OpenAIBackend(
            base_url="https://api.together.xyz/v1",
            api_key=os.environ["TOGETHER_API_KEY"],
            model="mistralai/Mixtral-8x7B-Instruct-v0.1",
        )
    """

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
    ) -> None:
        self._api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self._model = model or os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", DEFAULT_MODEL)
        self._base_url = base_url or os.environ.get("OPENAI_BASE_URL")
        self._client = None  # lazy init

    def _get_client(self):  # type: ignore[return]
        if self._client is None:
            try:
                from openai import OpenAI  # noqa: PLC0415
            except ImportError as exc:
                raise BackendError(
                    "openai",
                    "The 'openai' package is not installed. Run: pip install openai",
                    cause=exc,
                ) from exc

            kwargs: dict = {"api_key": self._api_key or "none"}
            if self._base_url:
                kwargs["base_url"] = self._base_url

            self._client = OpenAI(**kwargs)
        return self._client

    def ask(self, system: str, user: str, max_tokens: int = 2048, timeout: int = 60) -> str:
        try:
            client = self._get_client()
            response = client.chat.completions.create(
                model=self._model,
                max_tokens=max_tokens,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            )
            return (response.choices[0].message.content or "").strip()
        except BackendError:
            raise
        except Exception as exc:
            raise BackendError("openai", str(exc), cause=exc) from exc


assert isinstance(OpenAIBackend(), Backend)