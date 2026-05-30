"""
koda.backends.registry
────────────────────────
Central registry mapping provider name strings to backend classes.

This is the scalability layer — adding a new provider never requires
touching existing code. Just:
    1. Write your backend class in a new file.
    2. Add one line to REGISTRY below.
    3. Done. The CLI, config system, and docs all pick it up automatically.

The registry intentionally uses lazy imports (factories) so installing
koda doesn't require every provider's SDK — only the one you use.
"""

from __future__ import annotations

from typing import Callable, TYPE_CHECKING

from koda.backends.base import Backend, BackendError

if TYPE_CHECKING:
    pass


# ── Registry ──────────────────────────────────────────────────────────────────
# Maps provider name → zero-arg factory that returns a configured Backend.
# Factories are called lazily so unused SDKs are never imported.

_REGISTRY: dict[str, Callable[[], Backend]] = {}


def register(name: str, factory: Callable[[], Backend]) -> None:
    """
    Register a backend factory under *name*.

    Can be used as a function or to allow third-party packages to extend
    koda with their own providers:

        from koda.backends.registry import register
        from mypackage.koda_backend import MyBackend
        register("myprovider", MyBackend)
    """
    _REGISTRY[name.lower()] = factory


def get(name: str) -> Backend:
    """
    Resolve *name* to a configured Backend instance.

    Raises
    ------
    BackendError
        If *name* is not registered, with a helpful list of known providers.
    """
    key = name.lower()
    factory = _REGISTRY.get(key)
    if factory is None:
        known = ", ".join(sorted(_REGISTRY))
        raise BackendError(
            "registry",
            f"Unknown backend '{name}'. Known providers: {known}. "
            "Register a custom one with koda.backends.registry.register().",
        )
    return factory()


def available() -> list[str]:
    """Return a sorted list of all registered provider names."""
    return sorted(_REGISTRY)


# ── Built-in registrations ────────────────────────────────────────────────────

def _make_anthropic() -> Backend:
    from koda.backends.anthropic import AnthropicBackend  # noqa: PLC0415
    return AnthropicBackend()


def _make_openai() -> Backend:
    from koda.backends.openai import OpenAIBackend  # noqa: PLC0415
    return OpenAIBackend()


def _make_ollama() -> Backend:
    from koda.backends.ollama import OllamaBackend  # noqa: PLC0415
    return OllamaBackend()


def _make_harness() -> Backend:
    from koda.backends.harness import HarnessBackend  # noqa: PLC0415
    return HarnessBackend(response="[harness] No response configured.")


register("anthropic", _make_anthropic)
register("openai",    _make_openai)
register("ollama",    _make_ollama)
register("harness",   _make_harness)

# Aliases
register("claude",  _make_anthropic)
register("chatgpt", _make_openai)
register("local",   _make_ollama)