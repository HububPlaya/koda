"""Local filesystem rule registry for testing and air-gapped environments."""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from koda.rule_registry.base import RuleRegistryBackend, RulePackage, SearchResult

log = logging.getLogger(__name__)


import os as _os
from pathlib import Path as _Path

_RULES_DIR = _Path(_os.environ.get("KODA_RULES_DIR") or os.environ.get("DEVAI_RULES_DIR", "~/.koda/rules")).expanduser()


class LocalBackend(RuleRegistryBackend):
    """
    Local filesystem rule registry.

    Stores packages under ``~/.koda/rules/published/{name}/{version}/``.

    Source format: ``local:///path/to/package`` or ``local://name``

    Use for:
      - Local development and testing
      - Air-gapped environments with no internet access
      - CI with pre-bundled rule packages
    """

    def push(self, package: RulePackage, version: str, token: str | None = None) -> str:
        import koda.rule_registry.registry as _reg  # noqa: PLC0415
        base = _reg._RULES_DIR / "published" / package.name / version
        base.mkdir(parents=True, exist_ok=True)
        bundle = base / "koda-rules.json"
        bundle.write_text(json.dumps(package.to_dict(), indent=2))
        return f"local://{bundle}"

    def pull(self, source: str, version: str | None = None, token: str | None = None) -> RulePackage:
        path = _Path(source.removeprefix("local://"))
        if path.is_file():
            return RulePackage.from_dict(json.loads(path.read_text()))
        if path.is_dir():
            import koda.rule_registry.registry as _reg  # noqa: PLC0415
            dirs = sorted(path.iterdir(), reverse=True)
            target = (
                path / version / "koda-rules.json" if version else dirs[0] / "koda-rules.json"
            )
            return RulePackage.from_dict(json.loads(target.read_text()))
        raise FileNotFoundError(f"Local rules not found: {path}")

    def search(self, query: str, token: str | None = None) -> list[SearchResult]:
        import koda.rule_registry.registry as _reg  # noqa: PLC0415
        base = _reg._RULES_DIR / "published"
        if not base.exists():
            return []
        return [
            SearchResult(name=d.name, source=f"local://{d}")
            for d in base.iterdir()
            if query.lower() in d.name.lower()
        ]

    def list_versions(self, source: str, token: str | None = None) -> list[str]:
        path = _Path(source.removeprefix("local://"))
        if path.is_dir():
            return sorted([d.name for d in path.iterdir() if d.is_dir()], reverse=True)
        return []