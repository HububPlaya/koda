"""
koda.diff_review
─────────────────
Diff-aware review: focuses AI only on changed lines + context.
Dramatically reduces token cost on active codebases.

    koda review --diff-only --since-ref main
    koda review --diff-only --staged
"""
from __future__ import annotations

import re
import subprocess
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from koda.ai import ask
from koda.finding import Finding
from koda.reviewer.core import SEVERITY_COLOR, SEVERITY_RANK
SEVERITY_ORDER = SEVERITY_RANK
from koda import config as cfg
from koda.cache import get_cache

BASE_SYSTEM_FALLBACK = """You are a senior software engineer performing a code review.
Return ONLY a JSON array of findings with keys: severity, line, title, detail.
"""
SYSTEM = BASE_SYSTEM_FALLBACK + """
IMPORTANT: Focus your review ONLY on the changed lines (marked with + in the diff).
Only flag issues that are in or directly caused by the changed code.
Ignore pre-existing issues in unchanged lines.
"""


@dataclass
class FileDiff:
    filepath: Path
    diff_text: str
    added_lines: list[tuple[int, str]]  # (line_num, content)
    context_source: str                  # full file for context


def get_file_diffs(ref: str = "HEAD~1", staged: bool = False) -> list[FileDiff]:
    """Get diffs for changed files."""
    cmd = ["git", "diff", "--cached"] if staged else ["git", "diff", ref]
    try:
        result = subprocess.run(cmd + ["--unified=5"], capture_output=True, text=True)
        if result.returncode != 0:
            return []
    except FileNotFoundError:
        return []

    diffs: list[FileDiff] = []
    current_file: str | None = None
    current_diff_lines: list[str] = []
    added: list[tuple[int, str]] = []
    line_num = 0

    for line in result.stdout.splitlines(keepends=True):
        if line.startswith("+++ b/"):
            if current_file and current_diff_lines:
                _finalize_diff(current_file, current_diff_lines, added, diffs)
            current_file = line[6:].strip()
            current_diff_lines = []
            added = []
            line_num = 0
        elif line.startswith("@@ "):
            m = re.search(r"\+(\d+)", line)
            line_num = int(m.group(1)) - 1 if m else 0
            current_diff_lines.append(line)
        elif line.startswith("+") and not line.startswith("+++"):
            line_num += 1
            added.append((line_num, line[1:].rstrip()))
            current_diff_lines.append(line)
        elif line.startswith("-") and not line.startswith("---"):
            current_diff_lines.append(line)
        else:
            if not line.startswith("---") and not line.startswith("diff ") and not line.startswith("index "):
                line_num += 1
            current_diff_lines.append(line)

    if current_file and current_diff_lines:
        _finalize_diff(current_file, current_diff_lines, added, diffs)

    return diffs


def _finalize_diff(filepath_str: str, diff_lines: list[str],
                   added: list[tuple[int, str]], diffs: list[FileDiff]) -> None:
    filepath = Path(filepath_str)
    if not filepath.exists() or not added:
        return
    try:
        source = filepath.read_text(errors="replace")
    except OSError:
        source = ""
    diffs.append(FileDiff(
        filepath=filepath,
        diff_text="".join(diff_lines),
        added_lines=added,
        context_source=source,
    ))


def review_diff(file_diff: FileDiff) -> list[Finding]:
    """Review only the changed lines of a file."""
    if not file_diff.added_lines:
        return []

    conf  = cfg.get()
    cache = get_cache()
    key   = file_diff.diff_text

    cached = cache.get(key, "diff_review", model=conf.model or "")
    if cached:
        return [Finding(**f) for f in cached]

    # Build focused prompt
    added_preview = "\n".join(
        f"  Line {ln}: {text}"
        for ln, text in file_diff.added_lines[:50]
    )
    prompt = textwrap.dedent(f"""
        File: {file_diff.filepath}

        Changed lines (these are what you should review):
        {added_preview}

        Full diff for context:
        ```diff
        {file_diff.diff_text[:3000]}
        ```

        Full file for broader context:
        ```
        {file_diff.context_source[:2000]}
        ```
    """).strip()

    try:
        import json
        raw  = ask(SYSTEM, prompt)
        data = json.loads(raw) if raw.startswith("[") else \
               json.loads(raw[raw.find("["):raw.rfind("]")+1]) if "[" in raw else []
    except Exception:
        data = []

    findings = [
        Finding(severity=f.get("severity","suggestion"), line=f.get("line"),
                title=f.get("title",""), detail=f.get("detail",""))
        for f in data
    ]

    # Filter
    ignore = conf.ignore_rules
    threshold = SEVERITY_RANK.get(conf.severity_threshold, 2)
    findings = [f for f in findings
                if not any(r.lower() in f.title.lower() for r in ignore)
                and SEVERITY_RANK.get(f.severity, 2) <= threshold]

    cache.set(key, "diff_review", [vars(f) for f in findings], model=conf.model or "")
    return findings


def review_diff_text(diff_text: str) -> list:
    """Review a raw unified diff string for issues. Returns list of Finding."""
    from koda.finding import Finding  # noqa: PLC0415
    from koda.ai import ask           # noqa: PLC0415
    import json as _json
    if not diff_text.strip():
        return []
    system = (
        "You are a code reviewer. Review only ADDED lines (starting with +) "
        "in this diff for bugs, security issues, and quality problems. "
        'Return JSON: [{"severity":"critical"|"warning"|"suggestion",'
        '"line":null,"title":"...","detail":"..."}]. '
        "Empty array [] if no issues."
    )
    try:
        raw  = ask(system, f"Diff:\n{diff_text[:8000]}")
        text = raw.strip()
        start, end = text.find("["), text.rfind("]") + 1
        if start == -1:
            return []
        data = _json.loads(text[start:end])
        return [Finding.from_dict(item) for item in data if isinstance(item, dict)]
    except Exception:
        return []