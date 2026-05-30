"""
koda.coverage_integration
────────────────────────────────
Integrates with coverage.py to prioritize reviewing uncovered code
and generate tests specifically for untested paths.

    # Run with coverage first
    coverage run -m pytest
    coverage json -o coverage.json

    # Then koda review focusing on uncovered code
    koda review --coverage coverage.json

    # Generate tests for uncovered paths
    koda test-gen src/auth.py --coverage coverage.json
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class FileCoverage:
    filepath:         str
    executed_lines:   set[int]
    missing_lines:    set[int]
    coverage_pct:     float
    uncovered_ranges: list[tuple[int, int]] = field(default_factory=list)

    @property
    def has_gaps(self) -> bool:
        return len(self.missing_lines) > 0

    @property
    def priority_score(self) -> float:
        """Higher score = higher priority for review. Uncovered critical code."""
        # Files with low coverage get higher priority
        return 1.0 - (self.coverage_pct / 100.0)


@dataclass
class CoverageReport:
    files: dict[str, FileCoverage]
    total_coverage: float
    source_root: str = ""

    def lowest_coverage(self, limit: int = 10) -> list[FileCoverage]:
        """Return files with the lowest coverage, highest priority first."""
        return sorted(
            [f for f in self.files.values() if f.has_gaps],
            key=lambda f: f.coverage_pct,
        )[:limit]

    def uncovered_files(self, threshold: float = 80.0) -> list[FileCoverage]:
        """Return files below the coverage threshold."""
        return [f for f in self.files.values() if f.coverage_pct < threshold]

    def get_uncovered_lines(self, filepath: str) -> set[int]:
        """Return uncovered line numbers for a specific file."""
        fc = self.files.get(filepath) or self.files.get(
            str(Path(filepath).resolve()), None
        )
        return fc.missing_lines if fc else set()


def load_coverage_json(path: Path) -> CoverageReport:
    """
    Load a coverage.py JSON report.
    Generate with: coverage json -o coverage.json
    """
    data  = json.loads(path.read_text())
    files: dict[str, FileCoverage] = {}

    for filepath, info in data.get("files", {}).items():
        executed = set(info.get("executed_lines", []))
        missing  = set(info.get("missing_lines", []))
        total    = len(executed) + len(missing)
        pct      = (len(executed) / total * 100) if total > 0 else 100.0

        # Group missing lines into ranges for easier display
        sorted_missing = sorted(missing)
        ranges: list[tuple[int, int]] = []
        if sorted_missing:
            start = end = sorted_missing[0]
            for ln in sorted_missing[1:]:
                if ln == end + 1:
                    end = ln
                else:
                    ranges.append((start, end))
                    start = end = ln
            ranges.append((start, end))

        files[filepath] = FileCoverage(
            filepath=filepath,
            executed_lines=executed,
            missing_lines=missing,
            coverage_pct=round(pct, 1),
            uncovered_ranges=ranges,
        )

    total_summary = data.get("totals", {})
    total_pct = total_summary.get("percent_covered", 0.0)

    return CoverageReport(
        files=files,
        total_coverage=round(total_pct, 1),
        source_root=data.get("meta", {}).get("root", ""),
    )


def load_coverage_xml(path: Path) -> CoverageReport:
    """
    Load a coverage.py XML report (cobertura format).
    Generate with: coverage xml -o coverage.xml
    """
    try:
        import xml.etree.ElementTree as ET
    except ImportError:
        return CoverageReport(files={}, total_coverage=0.0)

    tree = ET.parse(str(path))
    root = tree.getroot()
    files: dict[str, FileCoverage] = {}

    for cls in root.findall(".//class"):
        filename = cls.get("filename", "")
        executed = set()
        missing  = set()
        for line in cls.findall(".//line"):
            ln = int(line.get("number", 0))
            if line.get("hits", "0") != "0":
                executed.add(ln)
            else:
                missing.add(ln)

        total = len(executed) + len(missing)
        pct   = (len(executed) / total * 100) if total > 0 else 100.0
        files[filename] = FileCoverage(
            filepath=filename,
            executed_lines=executed,
            missing_lines=missing,
            coverage_pct=round(pct, 1),
        )

    line_rate = float(root.get("line-rate", "0"))
    return CoverageReport(files=files, total_coverage=round(line_rate * 100, 1))


def prioritize_files_by_coverage(
    files: list[Path],
    coverage: CoverageReport,
    min_pct: float = 80.0,
) -> list[Path]:
    """
    Sort files by priority for review, putting low-coverage files first.
    Files with coverage above min_pct are deprioritized.
    """
    def _priority(f: Path) -> float:
        fc = coverage.files.get(str(f)) or coverage.files.get(str(f.resolve()))
        if fc is None:
            return 0.5   # unknown coverage — medium priority
        if fc.coverage_pct >= min_pct:
            return 0.0   # well-covered — low priority
        return fc.priority_score

    return sorted(files, key=_priority, reverse=True)


def build_coverage_aware_prompt(
    source: str,
    filepath: Path,
    coverage: CoverageReport,
) -> str:
    """
    Add coverage context to the review prompt so the AI focuses on
    uncovered lines.
    """
    uncovered = coverage.get_uncovered_lines(str(filepath))
    if not uncovered:
        return ""

    ranges = []
    sorted_lines = sorted(uncovered)
    if sorted_lines:
        start = end = sorted_lines[0]
        for ln in sorted_lines[1:]:
            if ln == end + 1:
                end = ln
            else:
                ranges.append(f"{start}-{end}" if start != end else str(start))
                start = end = ln
        ranges.append(f"{start}-{end}" if start != end else str(start))

    return (
        f"\n\nCoverage context: The following lines are NOT covered by tests: "
        f"{', '.join(ranges[:20])}. "
        f"Pay special attention to bugs in these uncovered paths. "
        f"Overall coverage: {coverage.files.get(str(filepath), type('', (), {'coverage_pct': '?'})()).coverage_pct}%"
    )


def generate_coverage_focused_prompt(
    source: str,
    filepath: Path,
    coverage: CoverageReport,
) -> str:
    """
    Build a test generation prompt that focuses on uncovered lines.
    """
    uncovered = coverage.get_uncovered_lines(str(filepath))
    if not uncovered:
        return ""

    lines = source.splitlines()
    uncovered_snippets = []
    for ln in sorted(uncovered)[:20]:
        if 0 < ln <= len(lines):
            uncovered_snippets.append(f"  Line {ln}: {lines[ln-1].strip()}")

    return (
        f"\n\nThe following lines are NOT covered by existing tests. "
        f"Generate tests specifically for these paths:\n"
        + "\n".join(uncovered_snippets)
    )


# ── Coverage quality gate ─────────────────────────────────────────────────────

def coverage_gate(
    coverage_file: str | Path,
    threshold: float = 80.0,
    max_drop: float | None = None,
    previous_file: str | Path | None = None,
) -> dict:
    """
    Quality gate: fail if coverage is below threshold or dropped too much.

    Parameters
    ----------
    coverage_file:   Path to coverage.xml or coverage.json (current run).
    threshold:       Minimum acceptable coverage percentage (default 80%).
    max_drop:        Maximum allowed coverage drop in percentage points.
                     E.g. max_drop=5 → fail if coverage fell by more than 5pp.
    previous_file:   Path to previous coverage.xml for comparison.
                     If None, only checks absolute threshold.

    Returns
    -------
    dict with keys:
        passed         bool   — True if gate passed
        coverage_pct   float  — current coverage %
        previous_pct   float | None  — previous coverage %
        drop           float | None  — coverage drop (positive = dropped)
        threshold      float
        max_drop       float | None
        reason         str    — human-readable explanation

    Usage in CI:
        gate = coverage_gate("coverage.xml", threshold=80, max_drop=5)
        if not gate["passed"]:
            sys.exit(1)

    koda CLI:
        koda coverage-gate coverage.xml --threshold 80 --max-drop 5
    """
    from pathlib import Path as _P

    def _load(fpath) -> float:
        """Load line coverage % from coverage.xml or coverage.json."""
        p = _P(fpath)
        if not p.exists():
            raise FileNotFoundError(f"Coverage file not found: {fpath}")
        if p.suffix == ".json":
            cov = load_coverage_json(p)
        else:
            cov = load_coverage_xml(p)
        rate = getattr(cov, "line_rate", None)
        if rate is not None:
            return round(float(rate) * 100, 2)
        # Fallback: try coverage_percent attribute
        pct = getattr(cov, "coverage_percent", None)
        return round(float(pct), 2) if pct is not None else 0.0

    current_pct  = _load(coverage_file)
    previous_pct = _load(previous_file) if previous_file else None
    drop         = round(previous_pct - current_pct, 2) if previous_pct is not None else None

    # Evaluate gate
    below_threshold = current_pct < threshold
    dropped_too_much = (
        drop is not None and max_drop is not None and drop > max_drop
    )
    passed = not below_threshold and not dropped_too_much

    # Build reason
    if passed:
        reason = f"Coverage {current_pct:.1f}% meets threshold {threshold:.1f}%"
        if drop is not None:
            reason += f" (change: {-drop:+.1f}pp)"
    elif below_threshold:
        reason = f"Coverage {current_pct:.1f}% is below threshold {threshold:.1f}%"
    else:
        reason = f"Coverage dropped {drop:.1f}pp (max allowed: {max_drop:.1f}pp)"

    return {
        "passed":        passed,
        "coverage_pct":  current_pct,
        "previous_pct":  previous_pct,
        "drop":          drop,
        "threshold":     threshold,
        "max_drop":      max_drop,
        "reason":        reason,
    }