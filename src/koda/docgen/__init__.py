"""
koda.docgen
────────────
Scans a Python file for undocumented public functions/classes and
generates Google-style docstrings for each one, then writes them back.

    koda docs src/utils.py
    koda docs src/utils.py --dry-run
    koda docs ./src --all
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

from rich.console import Console
from rich.syntax import Syntax

from koda.ai import ask

console = Console()

SYSTEM = """\
You are a Python documentation expert. Given a function or class definition,
write a Google-style docstring for it.

Return ONLY the docstring text (without the triple quotes).
Do not include the function signature or any other code.
Be concise but complete — cover Args, Returns, Raises where relevant.
"""


def _needs_docstring(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> bool:
    if node.name.startswith("_"):
        return False
    if not ast.get_docstring(node):
        return True
    return False


def _get_source_lines(source: str, node: ast.AST) -> str:
    lines = source.splitlines()
    start = node.lineno - 1  # type: ignore[attr-defined]
    end = node.end_lineno     # type: ignore[attr-defined]
    return "\n".join(lines[start:end])


def _indent_docstring(docstring: str, node: ast.AST) -> str:
    """Indent the docstring to match the function body indentation."""
    col = getattr(node, "col_offset", 0) + 4
    indent = " " * col
    lines = docstring.strip().splitlines()
    if len(lines) == 1:
        return f'{indent}"""{lines[0]}"""\n'
    body = "\n".join(f"{indent}{l}" for l in lines[1:])
    return f'{indent}"""{lines[0]}\n{body}\n{indent}"""\n'


def _insert_docstring(source: str, node: ast.AST, docstring: str) -> str:
    """Insert a docstring as the first line of a function/class body."""
    lines = source.splitlines(keepends=True)
    # Find the line after the def/class signature (may span multiple lines)
    insert_after = node.lineno  # type: ignore[attr-defined]

    # Walk past decorator lines and multi-line signatures
    for i in range(node.lineno - 1, node.end_lineno):  # type: ignore[attr-defined]
        line = lines[i]
        if line.rstrip().endswith(":"):
            insert_after = i + 1
            break

    doc_line = _indent_docstring(docstring, node)
    lines.insert(insert_after, doc_line)
    return "".join(lines)


def generate_docstrings(path: Path, dry_run: bool = False) -> int:
    """
    Add docstrings to all undocumented public functions/classes in *path*.
    Returns the number of docstrings added.
    """
    source = path.read_text()
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        console.print(f"[red]Syntax error in {path}: {exc}[/red]")
        return 0

    # Collect nodes that need docstrings (process in reverse order so
    # line insertions don't shift subsequent nodes)
    targets: list[ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if _needs_docstring(node):
                targets.append(node)

    targets.sort(key=lambda n: n.lineno, reverse=True)

    if not targets:
        console.print(f"[green]✓[/green] {path} — all public functions already documented")
        return 0

    console.print(f"[dim]{path} — {len(targets)} undocumented items found[/dim]")
    modified = source
    added = 0

    for node in targets:
        snippet = _get_source_lines(modified, node)
        prompt = textwrap.dedent(f"""
            File: {path}

            ```python
            {snippet[:2000]}
            ```
        """).strip()

        docstring = ask(SYSTEM, prompt)
        modified = _insert_docstring(modified, node, docstring)
        added += 1
        console.print(f"  [green]+[/green] {node.name}")  # type: ignore[attr-defined]

    if dry_run:
        console.print("\n[dim]Dry run — showing result, not writing.[/dim]")
        console.print(Syntax(modified, "python", theme="monokai", line_numbers=True))
    else:
        path.write_text(modified)
        console.print(f"\n[green]✓[/green] {added} docstrings written to {path}")

    return added