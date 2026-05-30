"""
koda.rule_registry.registry
──────────────────────────────
Backend registry: maps scheme strings to backend classes.
Supports register_backend() for custom backends.
"""
from __future__ import annotations

import logging
import os
import re as _re
from pathlib import Path
from typing import Any

from koda.rule_registry.base import RulePackage, RuleRegistryBackend, SearchResult
from koda.rule_registry.backends import (
    GitHubBackend, GitLabBackend, S3Backend, HTTPBackend, LocalBackend
)

log = logging.getLogger(__name__)

_RULES_DIR = Path(os.environ.get("KODA_RULES_DIR") or os.environ.get("DEVAI_RULES_DIR", "~/.koda/rules")).expanduser()
_LOCK_FILE  = Path("koda.rules.lock")

_BACKENDS: dict[str, type[RuleRegistryBackend]] = {
    "github": GitHubBackend,
    "gitlab": GitLabBackend,
    "s3":     S3Backend,
    "http":   HTTPBackend,
    "https":  HTTPBackend,
    "local":  LocalBackend,
}


def register_backend(scheme: str, cls: type[RuleRegistryBackend]) -> None:
    """
    Register a custom rule registry backend.

    Usage::

        from koda.rule_registry import register_backend, RuleRegistryBackend

        class MyBackend(RuleRegistryBackend):
            def push(self, package, version, token=None): ...
            def pull(self, source, version=None, token=None): ...
            def search(self, query, token=None): ...
            def list_versions(self, source, token=None): ...

        register_backend("myco", MyBackend)

    Then install from your backend::

        koda rules install myco://internal/security-rules@v1.0
    """
    _BACKENDS[scheme.lower()] = cls


def get_backend(source: str) -> tuple[RuleRegistryBackend, str]:
    """Parse a source URL and return (backend_instance, path)."""
    if "://" in source:
        scheme, path = source.split("://", 1)
    elif ":" in source and not source.startswith("http"):
        scheme, path = source.split(":", 1)
        path = path.lstrip("/")
    else:
        scheme, path = "github", source

    cls = _BACKENDS.get(scheme.lower())
    if cls is None:
        raise ValueError(
            f"Unknown backend: {scheme!r}. Available: {sorted(_BACKENDS)}. "
            "Register with koda.rule_registry.register_backend()"
        )
    if cls == HTTPBackend and scheme in ("http", "https"):
        import urllib.parse  # noqa: PLC0415
        host    = path.split("/")[0]
        backend = cls(base_url=f"{scheme}://{host}")
        path    = "/".join(path.split("/")[1:]) or path
    else:
        backend = cls()
    return backend, path