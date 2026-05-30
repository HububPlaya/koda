"""
koda.backends
──────────────
Public surface for the backend system.

Quick start
-----------
# Use a specific backend explicitly:
from koda.backends import AnthropicBackend, OpenAIBackend, OllamaBackend, HarnessBackend

backend = OpenAIBackend(api_key="sk-...", model="gpt-4o")
result  = backend.ask(system="You are...", user="Review this code...")

# Resolve by name (e.g. from config/env):
from koda.backends import get_backend
backend = get_backend("ollama")

# Register a custom provider:
from koda.backends import register_backend
register_backend("myprovider", MyCustomBackend)

# Check what's available:
from koda.backends import available_backends
print(available_backends())   # ['anthropic', 'chatgpt', 'claude', ...]

Implementing a custom backend
------------------------------
Any class with this method signature is a valid backend (structural typing):

    def ask(self, system: str, user: str, max_tokens: int = 2048, timeout: int = 60) -> str: ...

No subclassing needed.
"""

from koda.backends.base     import Backend, BackendError
from koda.backends.anthropic import AnthropicBackend
from koda.backends.openai   import OpenAIBackend
from koda.backends.ollama   import OllamaBackend
from koda.backends.harness  import HarnessBackend
from koda.backends.registry import get, register, available

# Friendly aliases
get_backend       = get
register_backend  = register
available_backends = available

__all__ = [
    "Backend",
    "BackendError",
    "AnthropicBackend",
    "OpenAIBackend",
    "OllamaBackend",
    "HarnessBackend",
    "get_backend",
    "register_backend",
    "available_backends",
]