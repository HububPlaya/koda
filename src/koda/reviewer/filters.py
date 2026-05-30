"""
koda.reviewer.filters
──────────────────────
Finding filter pipeline: ignore rules, severity threshold, deduplication.
"""
from __future__ import annotations

import hashlib
import logging
import os
import dataclasses
from pathlib import Path
from typing import Any

from koda.finding import Finding, SEVERITY_RANK

log = logging.getLogger(__name__)

def apply_severity_map(findings: list[Finding], conf) -> list[Finding]:
    """Remap severities based on [severity_map] config."""
    mapping = {k.lower(): v
               for k, v in (conf.get("severity_map", default={}) or {}).items()}
    if not mapping:
        return findings
    result = []
    for f in findings:
        new_sev = next(
            (sev for pat, sev in mapping.items() if pat in f.title.lower()),
            None
        )
        result.append(dataclasses.replace(f, severity=new_sev) if new_sev else f)
    return result


def apply_kodaignore(
    findings: list[Finding],
    filepath: str,
) -> list[Finding]:
    """Suppress findings matched by .kodaignore rules."""
    try:
        # get_ignore_rules imported at top
        rules = get_ignore_rules()
        return [
            f.suppress() if rules.is_suppressed(filepath, f.title) else f
            for f in findings
        ]
    except Exception:
        return findings


def apply_appeals(findings: list[Finding], filepath: str) -> list[Finding]:
    """Apply developer severity overrides from .koda_appeals.json."""
    try:
        from koda.appeals import get_appeals_store  # noqa: PLC0415
        store = get_appeals_store()
        return [
            f.with_appeal(appeal.appealed_severity, appeal.reason)
            if (appeal := store.get(f.fingerprint)) else f
            for f in findings
        ]
    except Exception:
        return findings


def apply_threshold(findings: list[Finding], threshold: str) -> list[Finding]:
    """Remove findings below the severity threshold."""
    min_rank = SEVERITY_RANK.get(threshold, 2)
    return [f for f in findings if SEVERITY_RANK.get(f.severity, 2) <= min_rank]


def apply_title_ignore(findings: list[Finding], ignore_rules: dict) -> list[Finding]:
    """Suppress findings matching [review.ignore_rules] config."""
    if not ignore_rules:
        return findings
    patterns = [p.lower() for p in ignore_rules]
    return [f for f in findings
            if not any(p in f.title.lower() for p in patterns)]




def apply_inline_suppression(
    source_lines: list[str],
    findings: list[Finding],
    filepath: str = "",
) -> list[Finding]:
    """
    Remove findings on lines annotated with inline suppression comments.
    Suppressed findings are recorded in the audit log for compliance trails.

    Supported markers (add to the end of the line):
      # koda: ignore
      # koda-ignore
      # noqa
      # type: ignore
    """
    _SUPPRESS = ("# koda: ignore", "# koda-ignore", "# devai: ignore", "# devai-ignore", "# noqa", "# type: ignore")
    result     = []
    suppressed = []

    for f in findings:
        line_idx = (f.line or 1) - 1
        if 0 <= line_idx < len(source_lines):
            line_text = source_lines[line_idx]
            matched   = next((m for m in _SUPPRESS if m in line_text), None)
            if matched:
                suppressed.append((f, matched, line_text.strip()))
                continue
        result.append(f)

    # Record suppressions in the audit log (non-blocking)
    if suppressed:
        try:
            from koda.audit import get_audit_log  # noqa: PLC0415
            audit = get_audit_log()
            if hasattr(audit, "record_suppression"):
                for finding, marker, line_text in suppressed:
                    audit.record_suppression(
                        filepath  = filepath or (finding.filepath or ""),
                        line      = finding.line or 0,
                        title     = finding.title,
                        severity  = finding.severity,
                        marker    = marker,
                        line_text = line_text[:120],
                    )
        except Exception as exc:
            log.debug("Could not record suppression in audit log: %s", exc)

    return result

def filter_suppressed(findings: list[Finding]) -> list[Finding]:
    """Remove all suppressed findings from the final list."""
    return [f for f in findings if not f.suppressed]


def run_filter_pipeline(
    findings: list[Finding],
    source_lines: list[str],
    filepath: str,
    conf,
) -> list[Finding]:
    """
    Apply the complete filter pipeline in correct order:
    1. Severity remapping (changes severity, doesn't remove)
    2. .kodaignore suppression (marks suppressed)
    3. inline # koda-ignore suppression (marks suppressed)
    4. Appeal application (changes severity, marks appealed)
    5. Title-based ignore rules (removes)
    6. Severity threshold (removes)
    7. Remove all suppressed findings
    """
    findings = apply_severity_map(findings, conf)
    findings = apply_kodaignore(findings, filepath)
    findings = apply_inline_suppression(source_lines, findings)
    findings = apply_appeals(findings, filepath)
    findings = apply_title_ignore(findings, conf.ignore_rules)
    findings = apply_threshold(findings, conf.severity_threshold)
    findings = filter_suppressed(findings)
    return findings


# ── Stage 9: deduplicate ─────────────────────────────────────────────────────

def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Remove duplicate findings by fingerprint. Keeps first occurrence."""
    seen: set[str] = set()
    result = []
    for f in findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            result.append(f)
    return result

def check_inline_suppression(source_lines: list[str], finding) -> bool:
    """Backward-compat alias — returns True if the finding is suppressed."""
    result = apply_inline_suppression(source_lines, [finding])
    return len(result) == 0   # suppressed = not in result