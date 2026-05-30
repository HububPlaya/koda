"""
koda.backends.base
───────────────────
Defines the Backend protocol — the single contract every AI provider must
satisfy. Any class that implements `ask()` with this signature is a valid
koda backend, no subclassing required (structural subtyping via Protocol).

Adding a new provider:
    1. Create src/koda/backends/myprovider.py
    2. Implement a class with ask(system, user, max_tokens) -> str
    3. Register it in src/koda/backends/registry.py
    That's it.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class Backend(Protocol):
    """
    Minimal interface all koda AI backends must satisfy.

    Implementations are free to do anything internally (HTTP, subprocess,
    in-process model, mock) as long as they return a plain string response.
    """

    def ask(
        self,
        system: str,
        user: str,
        max_tokens: int = 2048,
        timeout: int = 60,
    ) -> str:
        """
        Send a single-turn prompt and return the model's text response.

        Parameters
        ----------
        system:
            The system / instruction prompt (role context for the model).
        user:
            The user-facing message / question.
        max_tokens:
            Upper bound on response length. Backends may ignore this if the
            underlying API does not support it.

        Returns
        -------
        str
            The model's response, stripped of leading/trailing whitespace.

        Raises
        ------
        BackendError
            Wraps any provider-specific exception so callers don't need to
            import provider SDKs to handle errors.
        """
        ...


class BackendError(RuntimeError):
    """
    Raised by any backend when the underlying provider call fails.

    Wraps the original exception as __cause__ so the full chain is
    available for debugging without leaking provider-specific types.
    """

    def __init__(self, provider: str, message: str, cause: BaseException | None = None) -> None:
        super().__init__(f"[{provider}] {message}")
        self.provider = provider
        if cause is not None:
            self.__cause__ = cause