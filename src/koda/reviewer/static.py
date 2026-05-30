"""
koda.reviewer.static
─────────────────────
Static analysis: linters, Semgrep, and result aggregation.
"""
from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from koda.finding import Finding
from koda.reviewer.source import SourceFile

log = logging.getLogger(__name__)

@dataclass
class StaticAnalysisResult:
    findings:      list[Finding]
    linter_context: str   # formatted for AI prompt


def run_static_analysis(sf: SourceFile) -> StaticAnalysisResult:
    """
    Run zero-cost static analysis: koda rules + external linters.
    Result is used both as findings and as context for AI prompt.
    """
    from koda.rules import get_engine      # noqa: PLC0415
    from koda.linters import run_linters   # noqa: PLC0415

    engine = get_engine()

    # Run koda static rules
    raw_static = engine.run_static(sf.source, filepath=sf.path)
    static_findings = [
        Finding(severity=r.severity, line=r.line, title=r.title,
                detail=r.detail, filepath=str(sf.path),
                rule_name=r.rule_name if hasattr(r, "rule_name") else "",
                source="static")
        for r in raw_static
    ]

    # Run external linters (silently skipped if not installed)
    linter_results = run_linters(sf.path)
    linter_findings = [
        Finding(severity="warning" if lf.severity in ("error","warning") else "suggestion",
                line=lf.line, title=f"[{lf.code}] {lf.message}",
                detail=f"Reported by {lf.linter}. See {lf.linter} docs for details.",
                filepath=str(sf.path), rule_name=lf.code, source="linter")
        for lr in linter_results
        for lf in lr.findings
    ]

    # Run Semgrep semantic rules (silently skipped if not installed)
    semgrep_findings: list[Finding] = []
    semgrep_context  = ""
    try:
        from koda.semgrep_integration import run_semgrep, build_semgrep_context  # noqa: PLC0415
        semgrep_result   = run_semgrep(sf.path)
        semgrep_findings = semgrep_result.to_koda_findings()
        semgrep_context  = build_semgrep_context(semgrep_result)
    except ImportError:
        pass

    # Format linter output as AI prompt context
    linter_context = _format_linter_context(linter_results) + semgrep_context

    return StaticAnalysisResult(
        findings=static_findings + linter_findings + semgrep_findings,
        linter_context=linter_context,
    )


def _format_linter_context(linter_results: list) -> str:
    if not linter_results:
        return ""
    lines = []
    for lr in linter_results:
        if lr.findings:
            lines.append(f"\n{lr.linter} findings (do NOT duplicate these):")
            for f in lr.findings[:10]:
                lines.append(f"  Line {f.line or '?'}: [{f.code}] {f.message}")
    if not lines:
        return ""
    lines.append("\nFocus on issues the above tools cannot find: logical bugs, "
                 "business logic errors, context-dependent security issues.")
    return "\n".join(lines)