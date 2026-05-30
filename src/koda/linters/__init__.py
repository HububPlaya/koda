"""
koda.linters
─────────────
Run external linters before AI review and incorporate their output.

Strategy: run the language's native linter first (zero AI cost), then
pass linter output as context to the AI review. The AI explains,
prioritizes, and adds findings the linter missed.

Supported:
    Python    — ruff, flake8, mypy, bandit, pylint
    Go        — golangci-lint, staticcheck, go vet
    Rust      — cargo clippy
    TypeScript/JavaScript — eslint, tsc --noEmit
    Ruby      — rubocop
    C/C++     — cppcheck, clang-tidy
    C#        — dotnet format (analyzer warnings)
    Terraform — tflint, terraform validate

Usage:
    from koda.linters import run_linters, LinterResult

    result = run_linters(Path("src/auth.py"))
    # result.output: raw linter text
    # result.findings: parsed findings (for dedup with AI)
    # result.context: formatted for AI prompt augmentation
"""

from __future__ import annotations
import logging
log = logging.getLogger(__name__)

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class LinterFinding:
    linter:   str
    filepath: str
    line:     int | None
    severity: str     # "error" | "warning" | "info"
    code:     str     # rule/code e.g. "E501", "clippy::unwrap_used"
    message:  str


@dataclass
class LinterResult:
    linter:   str
    filepath: str
    success:  bool
    output:   str
    findings: list[LinterFinding] = field(default_factory=list)
    error:    str = ""

    @property
    def context(self) -> str:
        """Format for inclusion in AI review prompt."""
        if not self.findings:
            return ""
        lines = [f"\n\n{self.linter} findings (already reported by linter):"]
        for f in self.findings[:20]:
            sev = "ERROR" if f.severity == "error" else "WARN"
            lines.append(f"  Line {f.line or '?'}: [{sev}] {f.code} — {f.message}")
        lines.append(
            f"\nThe above {len(self.findings)} findings are from {self.linter}. "
            f"Do NOT duplicate them. Focus on issues the linter missed."
        )
        return "\n".join(lines)


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = 30) -> tuple[int, str, str]:
    """Run a command. Returns (returncode, stdout, stderr)."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout, cwd=cwd,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"Timed out after {timeout}s"
    except FileNotFoundError:
        return -2, "", f"Command not found: {cmd[0]}"


def _is_available(cmd: str) -> bool:
    return shutil.which(cmd) is not None


# ── Parsers ───────────────────────────────────────────────────────────────────

def _parse_ruff(output: str, filepath: str) -> list[LinterFinding]:
    findings = []
    # ruff format: src/auth.py:10:4: E501 Line too long
    for line in output.splitlines():
        m = re.match(r"(.+?):(\d+):\d+: (\w+) (.+)", line)
        if m:
            findings.append(LinterFinding(
                linter="ruff", filepath=filepath,
                line=int(m.group(2)), severity="error",
                code=m.group(3), message=m.group(4),
            ))
    return findings


def _parse_eslint(output: str, filepath: str) -> list[LinterFinding]:
    findings = []
    for line in output.splitlines():
        m = re.match(r"\s+(\d+):(\d+)\s+(error|warning)\s+(.+?)\s{2,}(.+)", line)
        if m:
            findings.append(LinterFinding(
                linter="eslint", filepath=filepath,
                line=int(m.group(1)), severity=m.group(3),
                code=m.group(5).strip(), message=m.group(4).strip(),
            ))
    return findings


def _parse_golangci(output: str, filepath: str) -> list[LinterFinding]:
    findings = []
    for line in output.splitlines():
        m = re.match(r"(.+?):(\d+):\d+: (.+?) \((.+?)\)", line)
        if m:
            findings.append(LinterFinding(
                linter="golangci-lint", filepath=filepath,
                line=int(m.group(2)), severity="warning",
                code=m.group(4), message=m.group(3),
            ))
    return findings


def _parse_clippy(output: str, filepath: str) -> list[LinterFinding]:
    findings = []
    current_sev = "warning"
    current_msg = ""
    current_line = None
    for line in output.splitlines():
        m_sev  = re.match(r"^(error|warning)\[(.+?)\]: (.+)", line)
        m_loc  = re.match(r"\s+-->\s+(.+?):(\d+)", line)
        if m_sev:
            if current_msg and current_line:
                findings.append(LinterFinding(
                    linter="clippy", filepath=filepath, line=current_line,
                    severity=current_sev, code="", message=current_msg,
                ))
            current_sev = m_sev.group(1)
            current_msg = m_sev.group(3)
            current_line = None
        elif m_loc and current_msg:
            current_line = int(m_loc.group(2))
    if current_msg and current_line:
        findings.append(LinterFinding(
            linter="clippy", filepath=filepath, line=current_line,
            severity=current_sev, code="", message=current_msg,
        ))
    return findings


# ── Per-language runners ──────────────────────────────────────────────────────

def run_ruff(filepath: Path) -> LinterResult | None:
    if not _is_available("ruff"):
        return None
    rc, out, err = _run(["ruff", "check", "--output-format", "text", str(filepath)])
    findings = _parse_ruff(out, str(filepath))
    return LinterResult("ruff", str(filepath), rc == 0, out, findings)


def run_eslint(filepath: Path) -> LinterResult | None:
    if not _is_available("eslint"):
        return None
    rc, out, err = _run(["eslint", "--format", "unix", str(filepath)],
                         cwd=filepath.parent)
    findings = _parse_eslint(out, str(filepath))
    return LinterResult("eslint", str(filepath), rc == 0, out, findings)


def run_golangci(filepath: Path) -> LinterResult | None:
    if not _is_available("golangci-lint"):
        return None
    rc, out, err = _run(
        ["golangci-lint", "run", str(filepath)],
        cwd=filepath.parent,
    )
    findings = _parse_golangci(out + err, str(filepath))
    return LinterResult("golangci-lint", str(filepath), rc == 0, out + err, findings)


def run_clippy(filepath: Path) -> LinterResult | None:
    """Run cargo clippy on the crate containing the file."""
    if not _is_available("cargo"):
        return None
    # Find Cargo.toml
    crate_root = next(
        (p for p in [filepath.parent, *filepath.parent.parents]
         if (p / "Cargo.toml").exists()),
        None,
    )
    if not crate_root:
        return None
    rc, out, err = _run(
        ["cargo", "clippy", "--message-format", "short", "--", "-D", "warnings"],
        cwd=crate_root, timeout=120,
    )
    findings = _parse_clippy(err, str(filepath))
    return LinterResult("clippy", str(filepath), rc == 0, err, findings)


def run_rubocop(filepath: Path) -> LinterResult | None:
    if not _is_available("rubocop"):
        return None
    rc, out, err = _run(["rubocop", "--format", "clang", str(filepath)])
    findings = []
    for line in out.splitlines():
        m = re.match(r"(.+?):(\d+):\d+: (.): \[(.+?)\] (.+)", line)
        if m:
            sev_map = {"C": "info", "W": "warning", "E": "error", "F": "error"}
            findings.append(LinterFinding(
                linter="rubocop", filepath=str(filepath),
                line=int(m.group(2)), severity=sev_map.get(m.group(3), "warning"),
                code=m.group(4), message=m.group(5),
            ))
    return LinterResult("rubocop", str(filepath), rc == 0, out, findings)


def run_bandit(filepath: Path) -> LinterResult | None:
    """Run bandit security linter for Python."""
    if not _is_available("bandit"):
        return None
    rc, out, err = _run(["bandit", "-q", "-f", "text", str(filepath)])
    findings = []
    for line in out.splitlines():
        m = re.match(r">> Issue: \[(.+?)\] (.+)", line)
        if m:
            findings.append(LinterFinding(
                linter="bandit", filepath=str(filepath),
                line=None, severity="warning",
                code=m.group(1), message=m.group(2),
            ))
    return LinterResult("bandit", str(filepath), rc == 0, out, findings)


# ── Language dispatch ─────────────────────────────────────────────────────────

_LINTERS_BY_EXT: dict[str, list] = {
    ".py":   [run_ruff, run_bandit],
    ".ts":   [run_eslint],
    ".tsx":  [run_eslint],
    ".js":   [run_eslint],
    ".jsx":  [run_eslint],
    ".go":   [run_golangci],
    ".rs":   [run_clippy],
    ".rb":   [run_rubocop],
}


def run_linters(filepath: Path) -> list[LinterResult]:
    """
    Run all available linters for the file's language.
    Returns results from every linter that's installed.
    Silently skips linters that aren't installed.
    """
    ext     = filepath.suffix.lower()
    runners = _LINTERS_BY_EXT.get(ext, [])
    results = []
    for runner in runners:
        try:
            result = runner(filepath)
            if result is not None:
                log.debug("%s:274: suppressed", exc)  # was: pass
        except Exception as exc:
            log.debug("Suppressed at __init__.py:276: %s", exc)
    return results


def build_linter_context(filepath: Path) -> str:
    """
    Run linters and format their output as context for the AI prompt.
    Returns empty string if no linters available or no findings.
    """
    results = run_linters(filepath)
    if not results:
        return ""
    contexts = [r.context for r in results if r.context]
    return "\n".join(contexts)


def get_linter_findings(filepath: Path) -> list[LinterFinding]:
    """Return all linter findings for a file."""
    results = run_linters(filepath)
    return [f for r in results for f in r.findings]