"""
koda.diff
──────────
Reads a git diff (stdin or file) and generates a structured PR description.

    git diff main | koda diff
    koda diff --from main --to HEAD
    koda diff --file my.patch
"""

from __future__ import annotations

import subprocess
import textwrap
from pathlib import Path

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel

from koda.ai import ask

console = Console()

SYSTEM = """\
You are a senior engineer writing a pull request description from a git diff.
Respond in markdown using this exact structure:

## Summary
One paragraph describing what this PR does and why.

## Changes
A concise bullet list of the meaningful changes (not a line-by-line restatement).
Group related changes together.

## Testing
What a reviewer should test or check to verify this works correctly.

## Notes for Reviewer
Anything non-obvious, design decisions made, trade-offs, or follow-up work needed.

Be precise and professional. Omit sections that aren't relevant.
"""


def _get_git_diff(from_ref: str = "main", to_ref: str = "HEAD") -> str:
    result = subprocess.run(
        ["git", "diff", f"{from_ref}...{to_ref}"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git diff failed: {result.stderr.strip()}")
    return result.stdout


def generate_pr_description(
    diff_text: str | None = None,
    from_ref: str = "main",
    to_ref: str = "HEAD",
    patch_file: Path | None = None,
) -> str:
    if patch_file:
        diff_text = patch_file.read_text()
    elif diff_text is None:
        diff_text = _get_git_diff(from_ref, to_ref)

    if not diff_text.strip():
        console.print("[yellow]No diff found — nothing to describe.[/yellow]")
        return ""

    # Truncate very large diffs — keep first 8000 chars
    if len(diff_text) > 8000:
        diff_text = diff_text[:8000] + "\n\n[... diff truncated for length ...]"

    prompt = textwrap.dedent(f"""
        Git diff ({from_ref} → {to_ref}):

        ```diff
        {diff_text}
        ```
    """).strip()

    result = ask(SYSTEM, prompt)
    console.print(Panel(Markdown(result), title="[bold]PR Description[/bold]", border_style="green"))
    return result


def generate_pr_description_from_text(diff_text: str) -> str:
    """Generate a PR description from a raw unified diff string."""
    from koda.ai import ask  # noqa: PLC0415
    if not diff_text.strip():
        return "No changes."
    system = (
        "You are a technical writer. Given a git diff, write a concise PR description "
        "with: a one-line summary, bullet points of changes, and any notable considerations. "
        "Be specific about what changed, not just which files."
    )
    return ask(system, f"Git diff:\n{diff_text[:8000]}")