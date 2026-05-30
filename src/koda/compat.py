"""
koda.compat
──────────
Environment variable compatibility layer.
KODA_* is the primary prefix. KODA_* still works as a legacy alias.

Usage (internal only):
    from koda.compat import env
    value = env("STORE_PATH", default=None)
    # Checks KODA_STORE_PATH first, then KODA_STORE_PATH
"""
from __future__ import annotations
import os


def env(key: str, default: str | None = None) -> str | None:
    """
    Read an environment variable with KODA_ prefix.
    Falls back to KODA_ prefix for backward compatibility.

    Example:
        env("BACKEND")  →  reads KODA_BACKEND, falls back to KODA_BACKEND
    """
    return (
        os.environ.get(f"KODA_{key}")
        or os.environ.get(f"KODA_{key}")
        or default
    )