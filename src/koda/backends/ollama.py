"""
koda.backends.ollama
─────────────────────
Backend for Ollama — run models fully locally, no API key needed.
https://ollama.com

Configuration (env vars):
    OLLAMA_HOST     optional, default: http://localhost:11434
    KODA_MODEL     optional, default: llama3

Setup:
    brew install ollama          # macOS
    ollama pull llama3           # download the model
    ollama serve                 # start the server (or it auto-starts)
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from koda.backends.base import Backend, BackendError

DEFAULT_HOST  = "http://localhost:11434"
DEFAULT_MODEL = "llama3"


class OllamaBackend:
    """
    Calls the Ollama local inference server via its REST API.

    No third-party SDK needed — uses only stdlib urllib so koda stays
    lean when Ollama is the chosen backend.

    Examples
    --------
    Default (llama3 on localhost):
        backend = OllamaBackend()

    Custom model / remote host:
        backend = OllamaBackend(model="mistral", host="http://192.168.1.10:11434")
    """

    def __init__(
        self,
        model: str | None = None,
        host: str | None = None,
    ) -> None:
        self._model = model or os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", DEFAULT_MODEL)
        self._host  = (host or os.environ.get("OLLAMA_HOST", DEFAULT_HOST)).rstrip("/")

    def ask(self, system: str, user: str, max_tokens: int = 2048, timeout: int = 60) -> str:
        url = f"{self._host}/api/chat"
        payload = json.dumps({
            "model": self._model,
            "stream": False,
            "options": {"num_predict": max_tokens},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user",   "content": user},
            ],
        }).encode()

        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = json.loads(resp.read())
                return data["message"]["content"].strip()
        except urllib.error.URLError as exc:
            raise BackendError(
                "ollama",
                f"Could not reach Ollama at {self._host}. "
                "Is the server running? Try: ollama serve",
                cause=exc,
            ) from exc
        except (KeyError, json.JSONDecodeError) as exc:
            raise BackendError("ollama", f"Unexpected response format: {exc}", cause=exc) from exc
        except Exception as exc:
            raise BackendError("ollama", str(exc), cause=exc) from exc


assert isinstance(OllamaBackend(), Backend)