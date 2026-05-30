"""
koda.workspace_context
───────────────────────
Workspace-wide context for AI code review.

Instead of reviewing each file in isolation, build a lightweight import graph
and pass relevant imported modules as context. This catches cross-file bugs
that per-file review misses — like using a function differently than it was
intended, or missing a security check that exists in a base class.

Copilot-style: when reviewing auth.py, include user.py, session.py, db.py
as context because auth.py imports from them.

Usage:
    from koda.workspace_context import build_context_map
    context_map = build_context_map(Path("src/"))
    # Pass to review():
    review(path="src/", context_aware=True)  # uses this automatically
"""
from __future__ import annotations

import ast
import logging
from pathlib import Path

log = logging.getLogger(__name__)

# Max chars of context to include per imported file (to stay within token limits)
_MAX_CONTEXT_CHARS = 2000
# Max imported files to include as context per file (to avoid prompt bloat)
_MAX_CONTEXT_FILES = 3


def _parse_imports(filepath: Path) -> list[str]:
    """
    Extract all local imports from a Python file.
    Returns list of module names (e.g. ["koda.auth", "koda.db"]).
    """
    try:
        src  = filepath.read_text(errors="replace")
        tree = ast.parse(src)
        imports: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imports.append(node.module)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
        return imports
    except Exception as exc:
        log.debug("import parse error %s: %s", filepath, exc)
        return []


def _resolve_module(module: str, root: Path, current: Path) -> Path | None:
    """Try to find the source file for a module name."""
    # Convert module.path → module/path.py or module/path/__init__.py
    parts = module.split(".")
    for base in [root, current.parent]:
        for candidate in [
            base / Path(*parts).with_suffix(".py"),
            base / Path(*parts) / "__init__.py",
        ]:
            if candidate.exists() and candidate != current:
                return candidate
    return None


def build_import_graph(
    root: Path,
    extensions: set[str] | None = None,
) -> dict[Path, list[Path]]:
    """
    Build an import graph for all Python files under root.
    Returns {file: [imported_files]} dict.
    """
    exts  = extensions or {".py"}
    files = [
        f for f in root.rglob("*")
        if f.suffix in exts
        and "__pycache__" not in str(f)
        and "node_modules" not in str(f)
    ]

    graph: dict[Path, list[Path]] = {}
    for filepath in files:
        imports   = _parse_imports(filepath)
        resolved  = []
        for mod in imports:
            p = _resolve_module(mod, root, filepath)
            if p:
                resolved.append(p)
        graph[filepath] = resolved[:_MAX_CONTEXT_FILES]  # cap per file

    return graph


def build_context_map(
    root: Path,
    extensions: set[str] | None = None,
) -> dict[Path, str]:
    """
    Build a context map: {filepath → context_string} where context_string
    contains abbreviated content of imported files.

    This is what gets passed to the AI prompt when reviewing each file,
    giving it awareness of what the imported modules actually do.
    """
    graph   = build_import_graph(root, extensions)
    context : dict[Path, str] = {}

    for filepath, imports in graph.items():
        if not imports:
            continue
        parts: list[str] = []
        for imported in imports:
            try:
                src = imported.read_text(errors="replace")
                # Extract just signatures and docstrings (not full implementation)
                sig = _extract_signatures(src)
                if sig:
                    parts.append(
                        f"# {imported.name} (imported)\n{sig[:_MAX_CONTEXT_CHARS]}"
                    )
            except Exception:
                log.debug("Workspace context error: %s", exc)
        if parts:
            context[filepath] = "\n\n".join(parts)

    log.info(
        "Workspace context: %d files with cross-file context (avg %d imports each)",
        len(context),
        sum(len(v) for v in graph.values()) // max(1, len(graph)),
    )
    return context


def _extract_signatures(source: str) -> str:
    """
    Extract function/class signatures and docstrings (not implementations).
    Keeps prompt context compact while preserving intent.
    """
    try:
        tree  = ast.parse(source)
        lines : list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.col_offset > 0:
                    continue  # skip nested; only top-level
                # Signature
                if isinstance(node, ast.ClassDef):
                    lines.append(f"class {node.name}:")
                else:
                    args = ", ".join(
                        a.arg for a in node.args.args
                        if a.arg != "self"
                    )
                    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
                    lines.append(f"{prefix} {node.name}({args}):")
                # Docstring
                if (node.body and isinstance(node.body[0], ast.Expr)
                        and isinstance(node.body[0].value, ast.Constant)):
                    doc = str(node.body[0].value.value).strip()
                    first_line = doc.splitlines()[0][:120]
                    lines.append(f"    \"{first_line}\"")
                lines.append("")
        return "\n".join(lines)
    except Exception:
        # Fallback: first N chars of source
        return source[:_MAX_CONTEXT_CHARS]


def get_cross_file_context(filepath: Path, context_map: dict[Path, str]) -> str:
    """Get the pre-computed context string for a file, or empty string."""
    return context_map.get(filepath, "")