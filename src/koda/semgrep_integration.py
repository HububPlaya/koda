"""
koda.semgrep_integration
─────────────────────────
Semantic rule matching via Semgrep before AI review.
Semgrep finds known vulnerability patterns with zero false positives
at zero AI cost. The AI then focuses on what Semgrep cannot find.

Semgrep community rules cover:
  - SQL injection patterns
  - XSS vulnerabilities
  - Path traversal
  - Hardcoded secrets
  - Insecure deserialization
  - 3000+ other patterns across 20+ languages

Usage:
    from koda.semgrep_integration import run_semgrep, SemgrepResult

    results = run_semgrep(Path("src/auth.py"))
    for r in results.findings:
        print(r.rule_id, r.message, r.line)

Install semgrep:
    pip install semgrep

Or use the free cloud rules:
    KODA_SEMGREP_RULES=p/python run koda review ./src
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from koda.finding import Finding

log = logging.getLogger(__name__)


@dataclass
class SemgrepFinding:
    rule_id:  str
    filepath: str
    line:     int | None
    message:  str
    severity: str   # "ERROR" | "WARNING" | "INFO"


@dataclass
class SemgrepResult:
    findings: list[SemgrepFinding] = field(default_factory=list)
    rules_run: int   = 0
    error:     str   = ""

    def to_koda_findings(self) -> list[Finding]:
        """Convert Semgrep findings to canonical koda Finding type."""
        sev_map = {"ERROR": "critical", "WARNING": "warning", "INFO": "suggestion"}
        return [
            Finding(
                severity=sev_map.get(f.severity, "warning"),
                line=f.line,
                title=f"[Semgrep] {f.rule_id.split('.')[-1].replace('-', ' ').title()}",
                detail=f.message,
                filepath=f.filepath,
                rule_name=f.rule_id,
                source="semgrep",
                confidence=0.95,  # Semgrep rules have very low false positive rate
                reasoning="Detected by Semgrep semantic rule — high confidence",
            )
            for f in self.findings
        ]


# Default rule sets to run (can be overridden via KODA_SEMGREP_RULES)
_DEFAULT_RULES_BY_LANGUAGE: dict[str, list[str]] = {
    "python":     ["p/python", "p/secrets", "p/owasp-top-ten"],
    "javascript": ["p/javascript", "p/typescript", "p/react", "p/secrets"],
    "typescript": ["p/typescript", "p/react", "p/secrets"],
    "go":         ["p/golang", "p/secrets"],
    "java":       ["p/java", "p/owasp-top-ten"],
    "ruby":       ["p/ruby", "p/rails"],
    "c":          ["p/c"],
    "cpp":        ["p/cpp"],
    "csharp":     ["p/csharp"],
    "php":        ["p/php"],
}

_EXT_TO_LANGUAGE: dict[str, str] = {
    ".py": "python", ".js": "javascript", ".ts": "typescript",
    ".tsx": "typescript", ".jsx": "javascript", ".go": "go",
    ".java": "java", ".rb": "ruby", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cs": "csharp", ".php": "php",
}


def is_semgrep_available() -> bool:
    """Return True if semgrep is installed and accessible."""
    return shutil.which("semgrep") is not None


def run_semgrep(
    filepath: Path,
    rules: list[str] | None = None,
    timeout: int = 60,
) -> SemgrepResult:
    """
    Run Semgrep on a single file.
    Returns SemgrepResult with findings. Never raises.

    Parameters
    ----------
    filepath: Path to scan.
    rules:    Semgrep rule configs (e.g. ["p/python", "p/secrets"]).
              Defaults to language-appropriate community rules.
    timeout:  Max seconds to wait for Semgrep.
    """
    if not is_semgrep_available():
        log.debug("Semgrep not available — skipping semantic analysis")
        return SemgrepResult()

    # Determine rules to use
    env_rules  = os.environ.get("KODA_SEMGREP_RULES") or os.environ.get("DEVAI_SEMGREP_RULES", "")
    lang       = _EXT_TO_LANGUAGE.get(filepath.suffix.lower(), "")
    if env_rules:
        active_rules = [r.strip() for r in env_rules.split(",")]
    elif rules:
        active_rules = rules
    elif lang in _DEFAULT_RULES_BY_LANGUAGE:
        active_rules = _DEFAULT_RULES_BY_LANGUAGE[lang]
    else:
        # Generic secrets scanning for any file type
        active_rules = ["p/secrets"]

    cmd = [
        "semgrep", "--json",
        "--quiet",
        "--timeout", str(timeout),
    ]
    for r in active_rules:
        cmd.extend(["--config", r])
    cmd.append(str(filepath))

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout + 5,
        )
        if result.returncode not in (0, 1):
            log.debug("Semgrep failed with code %d: %s", result.returncode, result.stderr[:200])
            return SemgrepResult(error=result.stderr[:200])

        data = json.loads(result.stdout or "{}")
        findings = []
        for r in data.get("results", []):
            findings.append(SemgrepFinding(
                rule_id  = r.get("check_id", ""),
                filepath = r.get("path", str(filepath)),
                line     = r.get("start", {}).get("line"),
                message  = r.get("extra", {}).get("message", ""),
                severity = r.get("extra", {}).get("severity", "WARNING").upper(),
            ))

        rules_run = len(data.get("stats", {}).get("rules", {}) or {})
        return SemgrepResult(findings=findings, rules_run=rules_run)

    except subprocess.TimeoutExpired:
        log.warning("Semgrep timed out on %s", filepath)
        return SemgrepResult(error="timeout")
    except json.JSONDecodeError as exc:
        log.debug("Semgrep output not JSON: %s", exc)
        return SemgrepResult()
    except Exception as exc:
        log.debug("Semgrep error: %s", exc)
        return SemgrepResult(error=str(exc))


def run_semgrep_on_directory(
    root: Path,
    rules: list[str] | None = None,
) -> dict[str, list[Finding]]:
    """
    Run Semgrep on all files under root.
    Returns {filepath: [Finding]} dict.
    """
    if not is_semgrep_available():
        return {}

    env_rules = os.environ.get("KODA_SEMGREP_RULES") or os.environ.get("DEVAI_SEMGREP_RULES", "")
    active_rules = (
        [r.strip() for r in env_rules.split(",")]
        if env_rules else (rules or ["p/python", "p/secrets", "p/owasp-top-ten"])
    )

    cmd = ["semgrep", "--json", "--quiet"]
    for r in active_rules:
        cmd.extend(["--config", r])
    cmd.append(str(root))

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        data   = json.loads(result.stdout or "{}")
        output: dict[str, list[Finding]] = {}

        sev_map = {"ERROR": "critical", "WARNING": "warning", "INFO": "suggestion"}
        for r in data.get("results", []):
            fp = r.get("path", "")
            f  = Finding(
                severity=sev_map.get(r.get("extra",{}).get("severity","WARNING").upper(), "warning"),
                line=r.get("start", {}).get("line"),
                title=f"[Semgrep] {r.get('check_id','').split('.')[-1].replace('-',' ').title()}",
                detail=r.get("extra", {}).get("message", ""),
                filepath=fp,
                rule_name=r.get("check_id", ""),
                source="semgrep",
                confidence=0.95,
            )
            output.setdefault(fp, []).append(f)

        return output
    except Exception as exc:
        log.warning("Semgrep directory scan failed: %s", exc)
        return {}


def build_semgrep_context(result: SemgrepResult) -> str:
    """Format Semgrep findings as AI prompt context."""
    if not result.findings:
        return ""
    lines = ["\nSemgrep semantic findings (do NOT duplicate these):"]
    for f in result.findings[:10]:
        lines.append(f"  Line {f.line or '?'}: [{f.rule_id}] {f.message[:100]}")
    lines.append("\nFocus on issues Semgrep rules cannot detect: "
                 "logical bugs, business logic errors, context-dependent issues.")
    return "\n".join(lines)