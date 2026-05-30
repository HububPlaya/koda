"""
koda.autofix
─────────────
Applies AI-generated fixes directly to source files.

    koda fix src/auth.py            # review + auto-apply fixes
    koda fix src/auth.py --dry-run  # show diff only, don't write
    koda fix src/ --severity critical  # only fix criticals

Workflow:
    1. Review the file (or load existing findings)
    2. For each finding, ask the AI to generate a precise patch
    3. Show a unified diff for approval (or --yes to skip)
    4. Apply the patch, verify it parses cleanly
    5. Report what was fixed
"""

from __future__ import annotations

import difflib
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.syntax import Syntax
from rich.panel import Panel

from koda.ai import ask

console = Console()

SYSTEM = """\
You are an expert software engineer applying a precise bug fix.
Given a source file and a specific finding, output the COMPLETE fixed version
of the file with the fix applied.

Rules:
- Output ONLY the fixed source code, nothing else
- No markdown fences, no explanation, no preamble
- Make the minimal change needed to fix the finding
- Preserve all formatting, indentation, and style
- If the fix cannot be applied safely, output the original file unchanged
"""


@dataclass
class FixResult:
    filepath: str
    finding_title: str
    applied: bool
    diff: str
    error: str = ""


def _generate_fix(source: str, filepath: Path, finding: Any) -> str:
    """Ask AI to produce the fixed source."""
    sev   = finding.severity if hasattr(finding, "severity") else finding.get("severity", "")
    title = finding.title    if hasattr(finding, "title")    else finding.get("title", "")
    detail= finding.detail   if hasattr(finding, "detail")   else finding.get("detail", "")
    line  = finding.line     if hasattr(finding, "line")     else finding.get("line")

    prompt = textwrap.dedent(f"""
        File: {filepath}
        Finding: [{sev}] {title}
        Location: line {line or 'unknown'}
        Detail: {detail}

        Source:
        {source}
    """).strip()

    return ask(SYSTEM, prompt)


def _unified_diff(original: str, fixed: str, filepath: str) -> str:
    orig_lines  = original.splitlines(keepends=True)
    fixed_lines = fixed.splitlines(keepends=True)
    diff = list(difflib.unified_diff(
        orig_lines, fixed_lines,
        fromfile=f"a/{filepath}", tofile=f"b/{filepath}",
        lineterm="",
    ))
    return "".join(diff)


def _is_valid_python(source: str) -> bool:
    try:
        compile(source, "<string>", "exec")
        return True
    except SyntaxError:
        return False


def fix_file(
    filepath: Path,
    findings: list[Any] | None = None,
    severity_filter: list[str] | None = None,
    dry_run: bool = False,
    yes: bool = False,
    workspace: Path | None = None,
) -> list[FixResult]:
    """
    Apply fixes for all (or filtered) findings in a file.

    Path traversal protected — workspace restricts which paths can be modified.

    Parameters
    ----------
    filepath:         File to fix.
    findings:         Pre-loaded findings. If None, reviews the file first.
    severity_filter:  Only fix these severities, e.g. ['critical', 'warning'].
    dry_run:          Show diffs but don't write.
    yes:              Auto-approve all fixes without prompting.
    workspace:        Root directory; files outside it are rejected for safety.
    """
    if workspace is not None:
        try:
            filepath.resolve().relative_to(workspace.resolve())
        except ValueError:
            raise ValueError(
                f"Security: {filepath} is outside workspace {workspace}. "
                "koda fix only modifies files within the workspace."
            )
    from koda.reviewer.core import _review_file  # noqa: PLC0415

    if findings is None:
        console.print(f"[dim]Reviewing {filepath} before fixing…[/dim]")
        findings = _review_file(filepath)

    if severity_filter:
        sev = lambda f: f.severity if hasattr(f,"severity") else f.get("severity","")
        findings = [f for f in findings if sev(f) in severity_filter]

    if not findings:
        console.print(f"[green]✓[/green] No fixable findings in {filepath}")
        return []

    results = []
    source  = filepath.read_text(errors="replace")
    current = source   # track accumulated fixes

    for finding in findings:
        title = finding.title if hasattr(finding,"title") else finding.get("title","")
        sev   = finding.severity if hasattr(finding,"severity") else finding.get("severity","")

        console.print(f"\n[bold]Finding:[/bold] [{sev}] {title}")
        console.print("[dim]Generating fix…[/dim]")

        try:
            fixed = _generate_fix(current, filepath, finding)
        except Exception as exc:
            results.append(FixResult(str(filepath), title, False, "", str(exc)))
            console.print(f"[red]  ✗ Could not generate fix: {exc}[/red]")
            continue

        if fixed.strip() == current.strip():
            console.print("[dim]  → No change (fix could not be applied safely)[/dim]")
            results.append(FixResult(str(filepath), title, False, "", "no change"))
            continue

        # Validate for Python files
        if filepath.suffix == ".py" and not _is_valid_python(fixed):
            console.print("[red]  ✗ Generated fix has syntax errors — skipping[/red]")
            results.append(FixResult(str(filepath), title, False, "", "syntax error in fix"))
            continue

        diff = _unified_diff(current, fixed, str(filepath))
        console.print(Syntax(diff, "diff", theme="monokai"))

        if dry_run:
            results.append(FixResult(str(filepath), title, False, diff))
            continue

        approved = yes
        if not approved:
            response = console.input("[bold]Apply this fix? [y/N/skip-all][/bold] ").strip().lower()
            if response == "skip-all":
                console.print("[dim]Skipping remaining fixes.[/dim]")
                break
            approved = response in ("y", "yes")

        if approved:
            current = fixed
            results.append(FixResult(str(filepath), title, True, diff))
            console.print(f"[green]  ✓ Fix applied[/green]")
        else:
            results.append(FixResult(str(filepath), title, False, diff))
            console.print("[dim]  → Skipped[/dim]")

    if not dry_run:
        backup_file(filepath)
        filepath.write_text(current)
        applied = sum(1 for r in results if r.applied)
        console.print(f"\n[green]✓[/green] {applied}/{len(results)} fixes applied to {filepath}")

    return results


def fix_directory(
    root: Path,
    extensions: set[str] | None = None,
    severity_filter: list[str] | None = None,
    dry_run: bool = False,
    yes: bool = False,
) -> dict[str, list[FixResult]]:
    """Fix all files under root."""
    from koda import config as cfg
    from koda.cache import repo_files, find_git_root

    exts   = extensions or set(cfg.get().review_extensions)
    ignore = cfg.get().review_ignore_paths
    git_root = find_git_root() or root
    files  = repo_files(root if root.is_dir() else git_root, exts, ignore)

    all_results: dict[str, list[FixResult]] = {}
    for f in files:
        results = fix_file(f, severity_filter=severity_filter, dry_run=dry_run, yes=yes)
        if results:
            all_results[str(f)] = results

    total_applied = sum(r.applied for rs in all_results.values() for r in rs)
    console.rule(f"[bold]Auto-fix complete[/bold] — {total_applied} fixes applied across {len(all_results)} files")
    return all_results


# ── Rollback support ──────────────────────────────────────────────────────────

import shutil
from datetime import datetime, timezone

_BACKUP_DIR = Path(".koda_backups")


def backup_file(filepath: Path) -> Path:
    """Create a timestamped backup before applying fixes."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup = _BACKUP_DIR / f"{filepath.name}.{ts}.bak"
    _BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(filepath, backup)
    return backup


def rollback_file(filepath: Path) -> bool:
    """Restore the most recent backup of a file."""
    if not _BACKUP_DIR.exists():
        console.print(f"[yellow]No backups found for {filepath}[/yellow]")
        return False

    backups = sorted(_BACKUP_DIR.glob(f"{filepath.name}.*.bak"), reverse=True)
    if not backups:
        console.print(f"[yellow]No backup found for {filepath.name}[/yellow]")
        return False

    most_recent = backups[0]
    shutil.copy2(most_recent, filepath)
    console.print(f"[green]✓[/green] Rolled back {filepath} from {most_recent.name}")
    return True


def list_backups() -> list[dict]:
    """List all available backups."""
    if not _BACKUP_DIR.exists():
        return []
    backups = sorted(_BACKUP_DIR.glob("*.bak"), reverse=True)
    return [
        {"backup": str(b), "original": b.name.rsplit(".", 2)[0],
         "timestamp": b.name.rsplit(".", 2)[1]}
        for b in backups
    ]