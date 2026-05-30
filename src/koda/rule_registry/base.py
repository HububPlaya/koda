"""
koda.rule_registry.base
────────────────────────
Core types (RulePackage, SearchResult) and the RuleRegistryBackend
abstract base class that all backends implement.
"""
from __future__ import annotations

import abc
import logging
from dataclasses import dataclass, field

log = logging.getLogger(__name__)


@dataclass
class RulePackage:
    """A versioned bundle of koda/Semgrep rules."""
    name:         str
    version:      str
    description:  str        = ""
    author:       str        = ""
    homepage:     str        = ""
    source:       str        = ""
    languages:    list[str]  = field(default_factory=list)
    tags:         list[str]  = field(default_factory=list)
    rules:        list[dict] = field(default_factory=list)
    dependencies: list[str]  = field(default_factory=list)
    sha256:       str        = ""
    installed_at: str        = ""

    def to_dict(self) -> dict:
        import dataclasses
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "RulePackage":
        valid = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**valid)


@dataclass
class SearchResult:
    """A search result from a rule registry backend."""
    name:        str
    source:      str
    description: str       = ""
    stars:       int       = 0
    versions:    list[str] = field(default_factory=list)
    tags:        list[str] = field(default_factory=list)


class RuleRegistryBackend(abc.ABC):
    """
    Abstract base class for rule registry backends.

    Subclass and implement the 4 abstract methods, then register::

        from koda.rule_registry import register_backend
        register_backend("myscheme", MyBackend)

    Users then install with::

        koda rules install myscheme://path/to/rules
    """

    @abc.abstractmethod
    def push(
        self, package: "RulePackage", version: str, token: str | None = None
    ) -> str:
        """Push a package to the registry. Returns the install URL."""
        ...

    @abc.abstractmethod
    def pull(
        self, source: str, version: str | None = None, token: str | None = None
    ) -> "RulePackage":
        """Pull a package from the registry."""
        ...

    @abc.abstractmethod
    def search(self, query: str, token: str | None = None) -> list["SearchResult"]:
        """Search for packages matching query."""
        ...

    @abc.abstractmethod
    def list_versions(self, source: str, token: str | None = None) -> list[str]:
        """List all available versions for a package."""
        ...

    def delete(self, source: str, version: str, token: str | None = None) -> bool:
        """Delete a specific version. Raise NotImplementedError if unsupported."""
        raise NotImplementedError(f"{type(self).__name__} does not support deletion")

    def validate_connection(self, token: str | None = None) -> bool:
        """Check that the backend is reachable. Returns True if OK."""
        return True