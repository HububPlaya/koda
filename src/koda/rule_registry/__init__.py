"""
koda.rule_registry
───────────────────
Enterprise rule registry with pluggable storage backends.

Architecture:
  base.py       — RulePackage, SearchResult, RuleRegistryBackend (ABC)
  backends/     — GitHubBackend, GitLabBackend, S3Backend, HTTPBackend, LocalBackend
  registry.py   — _BACKENDS dict, register_backend(), get_backend()
  manager.py    — RulePackageManager (install, upgrade, remove, list, lock)
  helpers.py    — init_package(), get_manager() singleton

Quick start::

    from koda.rule_registry import get_manager, register_backend

    # Install rules from GitHub
    mgr = get_manager()
    mgr.install("github:myorg/security-rules@v1.2.3")

    # Register a custom backend
    register_backend("myco", MyCompanyBackend)
    mgr.install("myco://internal/rules")
"""
from koda.rule_registry.base import (         # noqa: F401
    RulePackage,
    SearchResult,
    RuleRegistryBackend,
)
from koda.rule_registry.backends import (     # noqa: F401
    GitHubBackend,
    GitLabBackend,
    S3Backend,
    HTTPBackend,
    LocalBackend,
)
from koda.rule_registry.registry import (     # noqa: F401
    _BACKENDS,
    _RULES_DIR,
    register_backend,
    get_backend,
)
from koda.rule_registry.manager import (      # noqa: F401
    RulePackageManager,
)
from koda.rule_registry.helpers import (      # noqa: F401
    init_package,
    get_manager,
)

__all__ = [
    "RulePackage", "SearchResult", "RuleRegistryBackend",
    "GitHubBackend", "GitLabBackend", "S3Backend", "HTTPBackend", "LocalBackend",
    "_BACKENDS", "_RULES_DIR", "register_backend", "get_backend",
    "RulePackageManager",
    "init_package", "get_manager",
]