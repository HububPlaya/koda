"""
koda.testgen
─────────────
Reads a Python file and generates a pytest test suite for it.

    koda test-gen src/auth.py
    koda test-gen src/auth.py --output tests/test_auth.py
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

from rich.console import Console
from rich.syntax import Syntax

from koda.ai import ask
from koda import cache as cache_mod
from koda import config as cfg

console = Console()

SYSTEM = """\
You are an expert Python engineer writing a pytest test suite.
Given a source file, generate comprehensive tests that:

- Cover the happy path for every public function/method
- Cover edge cases (empty input, None, boundary values, type errors)
- Use pytest fixtures where appropriate
- Mock external dependencies (network, DB, filesystem) properly
- Include at least one parametrized test where it makes sense
- Are completely self-contained and runnable

Return ONLY valid Python code. No markdown fences, no explanation.
Start with imports. Use descriptive test names (test_<function>_<scenario>).
"""


def _list_public_functions(source: str) -> list[str]:
    """Extract names of public functions/methods from source."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    names = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                names.append(node.name)
    return names


def generate_tests(path: Path, output: Path | None = None) -> str:
    source = path.read_text(errors="replace")
    public_fns = _list_public_functions(source)

    conf = cfg.get()
    cache = cache_mod.get_cache()
    cached = cache.get(source, "testgen", model=conf.model or "")
    if cached:
        console.print(f"[dim]cache hit: {path}[/dim]")
        _show_and_write(cached, path, output)
        return cached

    prompt = textwrap.dedent(f"""
        File: {path}
        Public functions to test: {', '.join(public_fns) or 'all'}

        Source:
        ```python
        {source[:6000]}
        ```
    """).strip()

    result = ask(SYSTEM, prompt)

    # Strip accidental markdown fences
    if result.startswith("```"):
        lines = result.splitlines()
        result = "\n".join(
            l for l in lines
            if not l.strip().startswith("```")
        )

    cache.set(source, "testgen", result, model=conf.model or "")
    _show_and_write(result, path, output)
    return result


def _show_and_write(code: str, source_path: Path, output: Path | None) -> None:
    console.print(Syntax(code, "python", theme="monokai", line_numbers=True))

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(code)
        console.print(f"\n[green]✓[/green] Tests written to [bold]{output}[/bold]")
    else:
        suggested = source_path.parent / f"test_{source_path.name}"
        console.print(f"\n[dim]Tip: use --output {suggested} to save[/dim]")