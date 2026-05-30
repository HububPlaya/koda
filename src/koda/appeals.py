"""
koda.appeals
──────────────────
Finding severity appeal system.
Developers can override AI severity judgments and have their preferences
recorded and applied automatically to future runs.

.koda_appeals.json (project root):
    {
        "appeals": [
            {
                "fingerprint": "abc123def456",
                "filepath": "src/utils.py",
                "title": "Function too long",
                "original_severity": "warning",
                "appealed_severity": "suggestion",
                "reason": "This function is intentionally long — it's a data transformation pipeline.",
                "appealed_by": "alice",
                "appealed_at": "2026-05-27T10:00:00Z"
            }
        ]
    }

Usage:
    koda appeal src/utils.py --title "Function too long" --severity suggestion --reason "intentional"
    koda appeal --list
    koda appeal --undo abc123def456
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from koda.finding import Finding, VALID_SEVERITIES


APPEALS_FILE = ".koda_appeals.json"


@dataclass
class Appeal:
    fingerprint:       str
    filepath:          str
    title:             str
    original_severity: str
    appealed_severity: str
    reason:            str
    appealed_by:       str
    appealed_at:       str


class AppealsStore:
    """
    Loads and persists the .koda_appeals.json file.
    Applied automatically during review to override AI severity.
    """

    def __init__(self, path: Path | None = None) -> None:
        self._path    = path or Path(APPEALS_FILE)
        self._appeals = self._load()

    def _load(self) -> dict[str, Appeal]:
        if not self._path.exists():
            return {}
        try:
            data = json.loads(self._path.read_text())
            return {
                a["fingerprint"]: Appeal(**a)
                for a in data.get("appeals", [])
                if "fingerprint" in a
            }
        except (json.JSONDecodeError, KeyError, TypeError):
            return {}

    def _save(self) -> None:
        data = {"appeals": [asdict(a) for a in self._appeals.values()]}
        self._path.write_text(json.dumps(data, indent=2))

    def add(
        self,
        finding: Finding,
        new_severity: str,
        reason: str,
        by: str = "user",
    ) -> Appeal:
        if new_severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {new_severity}. Must be one of {VALID_SEVERITIES}")

        appeal = Appeal(
            fingerprint=finding.fingerprint,
            filepath=finding.filepath,
            title=finding.title,
            original_severity=finding.severity,
            appealed_severity=new_severity,
            reason=reason,
            appealed_by=by,
            appealed_at=datetime.now(timezone.utc).isoformat(),
        )
        self._appeals[finding.fingerprint] = appeal
        self._save()
        return appeal

    def remove(self, fingerprint: str) -> bool:
        if fingerprint in self._appeals:
            del self._appeals[fingerprint]
            self._save()
            return True
        return False

    def get(self, fingerprint: str) -> Appeal | None:
        return self._appeals.get(fingerprint)

    def all(self) -> list[Appeal]:
        return sorted(self._appeals.values(), key=lambda a: a.appealed_at, reverse=True)

    def apply(self, findings: list[Finding]) -> list[Finding]:
        """Apply all appeals to a list of findings. Returns new list (Finding is immutable)."""
        result = []
        for f in findings:
            appeal = self._appeals.get(f.fingerprint)
            if appeal:
                try:
                    f = f.with_appeal(appeal.appealed_severity, reason=appeal.reason)
                except (ValueError, AttributeError):
                    pass
            result.append(f)
        return result

    def apply_to_collection(self, findings: dict[str, list[Finding]]) -> dict[str, list[Finding]]:
        """Apply appeals to a filepath→findings dict."""
        for file_findings in findings.values():
            self.apply(file_findings)
        return findings


_store: AppealsStore | None = None


def get_appeals_store(path: Path | None = None) -> AppealsStore:
    global _store
    if _store is None or path is not None:
        _store = AppealsStore(path)
    return _store


def reset() -> None:
    global _store
    _store = None