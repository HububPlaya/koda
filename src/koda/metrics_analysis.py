"""
koda.metrics_analysis
──────────────────────
Code quality metrics without AI: complexity, duplication, and git churn.
Equivalent to Sourcery's quality dashboard.

Uses:
  - radon  (pip install radon)  — McCabe complexity, raw metrics
  - If radon missing: AST-based complexity estimate
  - git log — commit frequency (churn) per file

Usage:
    from koda.metrics_analysis import compute_metrics, render_metrics
    metrics = compute_metrics(Path("src/"))
    render_metrics(metrics)

CLI:
    koda metrics src/
"""
from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


@dataclass
class FileMetrics:
    filepath:     str
    complexity:   float      # McCabe cyclomatic complexity (avg per function)
    max_complexity: float    # Highest single-function complexity
    loc:          int        # Lines of code (non-blank, non-comment)
    churn:        int        # Number of commits touching this file (30d)
    duplication:  float      # Estimated duplication ratio 0.0–1.0
    grade:        str        # A–F (radon scale)

    @property
    def risk_score(self) -> float:
        """Combined risk = complexity * churn (high complexity + high churn = risky)."""
        return round(self.complexity * max(1, self.churn), 1)


def _radon_complexity(filepath: Path) -> tuple[float, float, str]:
    """Return (avg_complexity, max_complexity, grade) via radon or AST fallback."""
    try:
        r = subprocess.run(
            ["radon", "cc", "-s", "-a", str(filepath)],
            capture_output=True, text=True, timeout=10,
        )
        if r.returncode == 0 and r.stdout.strip():
            lines = r.stdout.strip().splitlines()
            # Last line: "Average complexity: A (1.5)"
            for line in reversed(lines):
                if "Average complexity:" in line:
                    import re
                    m = re.search(r"([A-F]) \(([0-9.]+)\)", line)
                    if m:
                        grade, avg = m.group(1), float(m.group(2))
                        # Max: find highest individual score
                        maxes = re.findall(r"\(([0-9.]+)\)", r.stdout)
                        max_c = max(float(x) for x in maxes) if maxes else avg
                        return avg, max_c, grade
    except (FileNotFoundError, Exception) as exc:
        log.debug("radon not available: %s", exc)

    # AST fallback: count branches as proxy for complexity
    try:
        import ast as _ast
        src  = filepath.read_text(errors="replace")
        tree = _ast.parse(src)
        counts = []
        for node in _ast.walk(tree):
            if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                branches = sum(
                    1 for n in _ast.walk(node)
                    if isinstance(n, (_ast.If, _ast.For, _ast.While,
                                      _ast.ExceptHandler, _ast.With))
                )
                counts.append(branches + 1)  # +1 for base path
        if counts:
            avg = sum(counts) / len(counts)
            max_c = max(counts)
            grade = "A" if avg <= 5 else "B" if avg <= 10 else "C" if avg <= 15 else "D" if avg <= 20 else "F"
            return round(avg, 1), float(max_c), grade
    except Exception as exc:
        log.debug("AST complexity failed: %s", exc)

    return 1.0, 1.0, "A"


def _git_churn(filepath: Path, days: int = 30) -> int:
    """Count commits touching this file in the last N days."""
    try:
        r = subprocess.run(
            ["git", "log", f"--since={days} days ago",
             "--oneline", "--", str(filepath)],
            capture_output=True, text=True, timeout=10,
            cwd=filepath.parent,
        )
        if r.returncode == 0:
            return len([l for l in r.stdout.strip().splitlines() if l.strip()])
    except Exception as exc:
        log.debug("git churn: %s", exc)
    return 0


def _estimate_duplication(filepath: Path) -> float:
    """Rough duplication estimate using line hashing (0.0 = none, 1.0 = all duplicate)."""
    try:
        lines = [
            l.strip() for l in filepath.read_text(errors="replace").splitlines()
            if l.strip() and not l.strip().startswith("#")
        ]
        if len(lines) < 5:
            return 0.0
        unique = len(set(lines))
        return round(1.0 - (unique / len(lines)), 2)
    except Exception:
        return 0.0


def _loc(filepath: Path) -> int:
    """Count non-blank, non-comment lines."""
    try:
        lines = filepath.read_text(errors="replace").splitlines()
        return sum(
            1 for l in lines
            if l.strip() and not l.strip().startswith(("#", "//", "/*", "*"))
        )
    except Exception:
        return 0


def compute_metrics(
    root: Path,
    extensions: set[str] | None = None,
    churn_days: int = 30,
    max_files: int = 200,
) -> list[FileMetrics]:
    """
    Compute quality metrics for all source files under root.

    Parameters
    ----------
    root:        Directory or single file to analyse.
    extensions:  File extensions to include (default: Python + JS + TS + Go + Rust).
    churn_days:  Lookback window for git churn.
    max_files:   Cap to avoid very long runs on huge repos.
    """
    _exts = extensions or {".py", ".js", ".ts", ".go", ".rs", ".java", ".kt", ".rb"}

    if root.is_file():
        files = [root]
    else:
        files = [
            f for f in root.rglob("*")
            if f.suffix in _exts
            and "__pycache__" not in str(f)
            and "node_modules" not in str(f)
            and ".git" not in str(f)
        ]

    results = []
    for filepath in sorted(files)[:max_files]:
        try:
            avg_c, max_c, grade = _radon_complexity(filepath)
            churn  = _git_churn(filepath, days=churn_days)
            dup    = _estimate_duplication(filepath)
            loc    = _loc(filepath)
            results.append(FileMetrics(
                filepath=str(filepath),
                complexity=avg_c,
                max_complexity=max_c,
                loc=loc,
                churn=churn,
                duplication=dup,
                grade=grade,
            ))
        except Exception as exc:
            log.debug("metrics error for %s: %s", filepath, exc)

    return sorted(results, key=lambda m: m.risk_score, reverse=True)


def render_metrics(metrics: list[FileMetrics], top_n: int = 20) -> None:
    """Print a rich table of quality metrics sorted by risk score."""
    from rich.console import Console
    from rich.table   import Table
    from rich         import box

    console = Console()
    if not metrics:
        console.print("[yellow]No files found.[/yellow]")
        return

    t = Table(box=box.SIMPLE, title="Code Quality Metrics")
    t.add_column("Grade", width=5)
    t.add_column("File",         min_width=25)
    t.add_column("Complexity",   justify="right", width=10)
    t.add_column("Max",          justify="right", width=5)
    t.add_column("LOC",          justify="right", width=6)
    t.add_column("Churn(30d)",   justify="right", width=10)
    t.add_column("Duplication",  justify="right", width=11)
    t.add_column("Risk",         justify="right", width=6)

    grade_color = {"A":"green","B":"green","C":"yellow","D":"red","F":"bold red"}

    for m in metrics[:top_n]:
        color = grade_color.get(m.grade, "white")
        dup_s = f"{m.duplication*100:.0f}%"
        t.add_row(
            f"[{color}]{m.grade}[/{color}]",
            m.filepath.split("/")[-1],
            f"{m.complexity:.1f}",
            f"{m.max_complexity:.0f}",
            str(m.loc),
            str(m.churn),
            dup_s,
            f"{m.risk_score:.0f}",
        )

    console.print(t)
    avg_c   = sum(m.complexity for m in metrics) / len(metrics)
    hotspot = metrics[0] if metrics else None
    console.print(f"  [dim]{len(metrics)} files analysed · avg complexity {avg_c:.1f}[/dim]")
    if hotspot:
        console.print(
            f"  [bold]Highest risk:[/bold] {hotspot.filepath.split('/')[-1]} "
            f"(complexity {hotspot.complexity:.1f} × churn {hotspot.churn})"
        )