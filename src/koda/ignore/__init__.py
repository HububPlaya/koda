"""
koda.ignore
────────────
Per-location finding suppression. Like .eslintignore but for koda.

.kodaignore file (place in project root):
    # Ignore entire file
    src/generated/migrations.py

    # Ignore specific rule in a file
    src/legacy/auth.py:Mutable default argument

    # Ignore entire directory
    vendor/

    # Glob patterns
    **/test_*.py:Missing type annotation
    **/*_pb2.py

Severity remapping in koda.toml:
    [severity_map]
    "Function too long"        = "suggestion"   # downgrade
    "Missing type annotation"  = "critical"     # upgrade
    "SQL injection"            = "critical"     # always critical
"""

from __future__ import annotations

import fnmatch
from pathlib import Path


class IgnoreRules:
    """
    Loaded from .kodaignore. Provides fast lookup for whether a
    (filepath, finding_title) combination should be suppressed.
    """

    def __init__(self, rules: list[tuple[str, str | None]]) -> None:
        # Each rule: (path_pattern, title_pattern_or_None)
        self._rules = rules

    @classmethod
    def load(cls, root: Path | None = None) -> "IgnoreRules":
        """Load .kodaignore from root (or search up to git root)."""
        search_root = root or Path.cwd()
        ignore_file: Path | None = None

        for parent in [search_root, *search_root.parents]:
            candidate = parent / ".kodaignore"
            if not candidate.exists():
                candidate = parent / ".devaiignore"  # legacy alias
            if candidate.exists():
                ignore_file = candidate
                break

        if ignore_file is None:
            return cls([])

        rules: list[tuple[str, str | None]] = []
        for line in ignore_file.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                path_part, title_part = line.split(":", 1)
                rules.append((path_part.strip(), title_part.strip()))
            else:
                rules.append((line, None))

        return cls(rules)

    def is_suppressed(self, filepath: str, title: str) -> bool:
        """Return True if this finding should be suppressed."""
        for path_pattern, title_pattern in self._rules:
            path_matches = (
                fnmatch.fnmatch(filepath, path_pattern) or
                fnmatch.fnmatch(filepath, f"**/{path_pattern}") or
                path_pattern.rstrip("/") in filepath
            )
            if not path_matches:
                continue
            if title_pattern is None:
                return True   # suppress entire file
            if fnmatch.fnmatch(title.lower(), title_pattern.lower()) or \
               title_pattern.lower() in title.lower():
                return True
        return False

    def filter(self, filepath: str, findings: list) -> list:
        """Filter a list of findings, removing suppressed ones."""
        return [f for f in findings
                if not self.is_suppressed(
                    filepath,
                    f.title if hasattr(f, "title") else f.get("title", "")
                )]


class SeverityMap:
    """
    Remaps finding severities based on koda.toml [severity_map] config.
    Allows teams to upgrade or downgrade specific finding types.
    """

    def __init__(self, mapping: dict[str, str]) -> None:
        # {title_substring_lower: new_severity}
        self._mapping = {k.lower(): v for k, v in mapping.items()}

    @classmethod
    def from_config(cls) -> "SeverityMap":
        from koda import config as cfg  # noqa: PLC0415
        mapping = cfg.get().get("severity_map", default={})
        return cls(mapping)

    def remap(self, finding: object) -> object:
        """
        Return finding with severity remapped if a rule matches.
        For immutable Finding (frozen dataclass), returns a new instance.
        For mutable dicts, modifies in place.
        """
        title = finding.title if hasattr(finding, "title") else finding.get("title", "")
        for pattern, new_sev in self._mapping.items():
            if pattern in title.lower():
                # Check if Finding is immutable (frozen dataclass)
                try:
                    from dataclasses import replace as dc_replace  # noqa: PLC0415
                    return dc_replace(finding, severity=new_sev)
                except TypeError:
                    # Mutable dict
                    finding["severity"] = new_sev
                    return finding
        return finding

    def remap_all(self, findings: list) -> list:
        return [self.remap(f) for f in findings]


_ignore_rules: IgnoreRules | None = None
_severity_map: SeverityMap | None = None


def get_ignore_rules() -> IgnoreRules:
    global _ignore_rules
    if _ignore_rules is None:
        _ignore_rules = IgnoreRules.load()
    return _ignore_rules


def get_severity_map() -> SeverityMap:
    global _severity_map
    if _severity_map is None:
        _severity_map = SeverityMap.from_config()
    return _severity_map


def reset() -> None:
    global _ignore_rules, _severity_map
    _ignore_rules = None
    _severity_map = None