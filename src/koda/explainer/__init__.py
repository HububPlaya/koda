"""
koda.explainer
───────────────
Explains any file, function, or module in plain English.
Great for onboarding new engineers to an unfamiliar codebase.

    koda explain src/auth/jwt.py
    koda explain src/models.py --function verify_token
    koda explain ./src --depth overview
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel

from koda.ai import ask
from koda import cache as cache_mod
from koda import config as cfg

console = Console()

SYSTEM_FILE = """\
You are a senior engineer explaining code to a teammate who is new to this codebase.
Explain the provided file clearly and concisely in markdown:

## Purpose
What this file does and why it exists.

## Key Components
The most important classes, functions, or constants — what each one does.

## How It Fits In
How this file connects to the rest of the system (inferred from imports and naming).

## Gotchas
Any non-obvious behaviour, side effects, or things a new engineer should watch out for.

Be conversational. Avoid restating the code line-by-line.
"""

SYSTEM_FUNCTION = """\
You are a senior engineer explaining a single function to a new teammate.
Respond in markdown:

## What It Does
One clear paragraph.

## Parameters & Return Value
What goes in, what comes out.

## How It Works
The key steps — focus on the non-obvious parts.

## Edge Cases & Gotchas
Anything surprising or worth knowing before using this function.
"""

SYSTEM_OVERVIEW = """\
You are a senior engineer giving a high-level tour of a codebase to a new hire.
You'll receive a list of files with their sizes. Respond in markdown:

## What This Codebase Does
2-3 sentences on the overall purpose.

## Architecture
How the code is organised — key directories/modules and their roles.

## Entry Points
Where execution starts (main scripts, CLI commands, API routes, etc.)

## Key Abstractions
The most important classes or patterns a new engineer needs to understand first.

## Suggested Reading Order
Which files to read first to get up to speed fastest.
"""


def _extract_function(source: str, name: str) -> str | None:
    """Extract a single function's source using the AST."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            lines = source.splitlines()
            return "\n".join(lines[node.lineno - 1 : node.end_lineno])
    return None


def explain_file(path: Path, function: str | None = None) -> str:
    source = path.read_text(errors="replace")

    if function:
        snippet = _extract_function(source, function)
        if snippet is None:
            console.print(f"[yellow]Function '{function}' not found in {path}[/yellow]")
            return ""
        system = SYSTEM_FUNCTION
        prompt = f"File: {path}\nFunction: {function}\n\n```python\n{snippet}\n```"
        cache_key = snippet
        cache_ns = f"explain:fn:{function}"
        title = f"[bold]{path.name}[/bold] · {function}()"
    else:
        system = SYSTEM_FILE
        prompt = f"File: {path}\n\n```\n{source[:6000]}\n```"
        cache_key = source
        cache_ns = "explain:file"
        title = f"[bold]{path.name}[/bold]"

    conf = cfg.get()
    cache = cache_mod.get_cache()
    cached = cache.get(cache_key, cache_ns, model=conf.model or "")
    if cached:
        console.print(f"[dim]cache hit: {path}[/dim]")
        console.print(Panel(Markdown(cached), title=title, border_style="blue"))
        return cached

    result = ask(system, prompt)
    cache.set(cache_key, cache_ns, result, model=conf.model or "")
    console.print(Panel(Markdown(result), title=title, border_style="blue"))
    return result


def explain_overview(root: Path, extensions: list[str] | None = None) -> str:
    exts = set(extensions or cfg.get().review_extensions)
    files = []
    for ext in exts:
        files.extend(root.rglob(f"*{ext}"))
    files = sorted(files)[:60]  # cap to avoid token explosion

    file_list = "\n".join(
        f"  {f.relative_to(root)}  ({f.stat().st_size} bytes)"
        for f in files
        if f.exists()
    )
    prompt = f"Root: {root}\n\nFiles:\n{file_list}"
    result = ask(SYSTEM_OVERVIEW, prompt)
    console.print(Panel(Markdown(result), title=f"[bold]{root}[/bold] — Overview", border_style="blue"))
    return result