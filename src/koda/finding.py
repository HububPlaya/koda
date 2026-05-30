"""
koda.finding — The single canonical Finding type for the entire koda codebase.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, replace
from typing import Any, Literal

VALID_SEVERITIES = frozenset({"critical", "hotspot", "warning", "suggestion"})
SeverityLiteral = Literal["critical", "hotspot", "warning", "suggestion"]
SEVERITY_RANK: dict[str, int] = {"critical": 0, "hotspot": 1, "warning": 2, "suggestion": 3}
SEVERITY_COLOR: dict[str, str] = {
    "critical":   "bold red",
    "hotspot":    "bold magenta",   # SonarCloud-style: needs human review
    "warning":    "yellow",
    "suggestion": "cyan",
}
LSP_SEVERITY: dict[str, int] = {"critical": 1, "hotspot": 1, "warning": 2, "suggestion": 3}
# hotspot: security-sensitive code that needs human review but shouldn't auto-fail
# Example: a hash function that could be weak depending on context


@dataclass(frozen=True)
class Finding:
    """
    Immutable canonical finding. Use Finding.from_dict() to parse AI output.
    Use replace() to create modified copies (frozen dataclass).

    Source of truth for: reviewer, SDK, API, store, all sinks.
    """
    severity:          str
    line:              int | None
    title:             str
    detail:            str
    filepath:          str   = ""
    rule_name:         str   = ""
    confidence:        float = 1.0
    reasoning:         str   = ""
    fingerprint:       str   = field(default="", compare=False)
    source:            str   = "ai"
    suppressed:        bool  = False
    appealed:          bool  = False
    original_severity: str   = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "severity",
            self.severity if self.severity in VALID_SEVERITIES else "suggestion")
        object.__setattr__(self, "confidence", max(0.0, min(1.0, float(self.confidence))))
        object.__setattr__(self, "title", str(self.title)[:200])
        object.__setattr__(self, "detail", str(self.detail)[:2000])
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint",
                hashlib.sha256(f"{self.filepath}:{self.title}".encode()).hexdigest()[:16])

    def __lt__(self, other: "Finding") -> bool:
        if self.rank != other.rank:
            return self.rank < other.rank
        return (self.line or 0) < (other.line or 0)

    @property
    def rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, 2)

    @property
    def color(self) -> str:
        return SEVERITY_COLOR.get(self.severity, "white")

    def is_at_least(self, threshold: str) -> bool:
        return self.rank <= SEVERITY_RANK.get(threshold, 2)

    def with_appeal(self, new_severity: str, reason: str = "") -> "Finding":
        if new_severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity {new_severity!r}")
        return replace(self, severity=new_severity, original_severity=self.severity,
                       appealed=True, reasoning=f"[APPEALED: {reason}] {self.reasoning}")

    def suppress(self) -> "Finding":
        return replace(self, suppressed=True)

    def with_filepath(self, filepath: str) -> "Finding":
        return replace(self, filepath=filepath, fingerprint="")

    def to_dict(self) -> dict[str, Any]:
        return {"severity": self.severity, "line": self.line, "title": self.title,
                "detail": self.detail, "filepath": self.filepath,
                "rule_name": self.rule_name, "confidence": self.confidence,
                "reasoning": self.reasoning, "fingerprint": self.fingerprint,
                "source": self.source, "suppressed": self.suppressed,
                "appealed": self.appealed, "original_severity": self.original_severity}

    def to_lsp(self) -> dict[str, Any]:
        line = max(0, (self.line or 1) - 1)
        return {"range": {"start": {"line": line, "character": 0},
                          "end":   {"line": line, "character": 999}},
                "severity": LSP_SEVERITY.get(self.severity, 3),
                "source": "koda", "message": f"{self.title}: {self.detail}",
                "code": self.rule_name or f"koda/{self.severity}"}

    def to_sarif_result(self) -> dict[str, Any]:
        level = {"critical": "error", "warning": "warning", "suggestion": "note"}
        return {"ruleId": self.rule_name or f"koda/{self.severity}",
                "level": level.get(self.severity, "note"),
                "message": {"text": f"{self.title}: {self.detail}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": self.filepath, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": max(1, self.line or 1)}}}]}

    @classmethod
    def from_dict(cls, data: dict[str, Any], filepath: str = "") -> "Finding":
        """Parse from any dict. Never raises — degrades gracefully."""
        raw_sev = data.get("severity", "suggestion")
        sev     = raw_sev if raw_sev in VALID_SEVERITIES else "suggestion"
        raw_line = data.get("line")
        try:
            line = int(raw_line) if raw_line is not None else None
        except (TypeError, ValueError):
            line = None
        try:
            confidence = float(data.get("confidence", 1.0))
        except (TypeError, ValueError):
            confidence = 1.0
        return cls(
            severity=sev, line=line,
            title=str(data.get("title", ""))[:200],
            detail=str(data.get("detail", ""))[:2000],
            filepath=str(data.get("filepath", filepath)),
            rule_name=str(data.get("rule_name", "")),
            confidence=confidence,
            reasoning=str(data.get("reasoning", "")),
            fingerprint=str(data.get("fingerprint") or ""),
            source=str(data.get("source", "ai")),
            suppressed=bool(data.get("suppressed", False)),
            appealed=bool(data.get("appealed", False)),
            original_severity=str(data.get("original_severity", "")),
        )

    @classmethod
    def from_ai_response(cls, data: dict[str, Any], filepath: str = "",
                         source: str = "ai") -> "Finding":
        f = cls.from_dict(data, filepath=filepath)
        return replace(f, source=source)

    def __repr__(self) -> str:
        loc = f":{self.line}" if self.line else ""
        return f"Finding({self.severity!r}, {self.filepath}{loc}, {self.title!r})"


# ── Inline suppression ────────────────────────────────────────────────────────

_INLINE_RE = re.compile(r"#\s*(?:koda-ignore|devai-ignore|koda:\s*ignore|devai:\s*ignore|noqa|type:\s*ignore)(?:\s*:\s*(.+))?$", re.IGNORECASE)


def check_inline_suppression(source_lines: list[str], finding: Finding) -> bool:
    if finding.line is None:
        return False
    idx = finding.line - 1
    if idx < 0 or idx >= len(source_lines):
        return False
    m = _INLINE_RE.search(source_lines[idx])
    if not m:
        return False
    rule_filter = (m.group(1) or "").strip().lower()
    if rule_filter:
        return (rule_filter in finding.title.lower() or
                rule_filter == finding.rule_name.lower())
    return True


def apply_inline_suppression(source_lines: list[str],
                              findings: list[Finding]) -> list[Finding]:
    return [f.suppress() if check_inline_suppression(source_lines, f) else f
            for f in findings]