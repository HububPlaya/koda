"""
koda.routing
─────────────
Selects the right model for each analysis based on:
  - Tool name (review, profile, explain, etc.)
  - File path patterns (auth/ gets powerful model, tests/ gets cheap model)
  - Code complexity (line count, cyclomatic complexity estimate)
  - Explicit override (--model flag or KODA_MODEL env)

koda.toml configuration:
    [models]
    default   = "claude-sonnet-4-20250514"  # fallback for everything
    review    = "claude-sonnet-4-20250514"
    profile   = "claude-haiku-4-5-20251001"  # fast/cheap for profiling
    explain   = "claude-sonnet-4-20250514"
    testgen   = "claude-sonnet-4-20250514"
    docgen    = "claude-haiku-4-5-20251001"
    queries   = "claude-sonnet-4-20250514"
    diff      = "claude-sonnet-4-20250514"

    # Path-based overrides (first match wins)
    [[models.path_rules]]
    pattern = "src/auth/**"
    model   = "claude-opus-4-6"   # security-sensitive paths get best model
    reason  = "Security-critical code"

    [[models.path_rules]]
    pattern = "tests/**"
    model   = "claude-haiku-4-5-20251001"
    reason  = "Test files need lighter review"

    [[models.path_rules]]
    pattern = "migrations/**"
    skip    = true
    reason  = "Auto-generated, skip review"

    # Complexity-based escalation
    [models.complexity]
    lines_threshold     = 300   # files over this get escalated model
    escalate_to         = "claude-opus-4-6"
    functions_threshold = 20    # files with many functions get escalated
"""

from __future__ import annotations

import ast
import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_MODEL = "claude-sonnet-4-20250514"

TOOL_DEFAULTS: dict[str, str] = {
    "review":   "claude-sonnet-4-20250514",
    "profile":  "claude-haiku-4-5-20251001",
    "explain":  "claude-sonnet-4-20250514",
    "testgen":  "claude-sonnet-4-20250514",
    "docgen":   "claude-haiku-4-5-20251001",
    "queries":  "claude-sonnet-4-20250514",
    "diff":     "claude-sonnet-4-20250514",
    "pytest":   "claude-haiku-4-5-20251001",
}


@dataclass
class RoutingDecision:
    model: str
    reason: str
    skip: bool = False
    tool: str = ""
    filepath: str = ""


@dataclass
class ComplexityInfo:
    lines: int
    functions: int
    classes: int
    max_depth: int
    score: int  # 0-100


def _estimate_complexity(source: str) -> ComplexityInfo:
    """Fast AST-based complexity estimate — no external deps."""
    lines = source.count("\n") + 1
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return ComplexityInfo(lines=lines, functions=0, classes=0, max_depth=0, score=min(100, lines // 5))

    functions = sum(1 for n in ast.walk(tree)
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
    classes   = sum(1 for n in ast.walk(tree) if isinstance(n, ast.ClassDef))

    # Estimate max nesting depth
    def _depth(node: ast.AST, d: int = 0) -> int:
        if isinstance(node, (ast.If, ast.For, ast.While, ast.With, ast.Try)):
            return max(_depth(c, d + 1) for c in ast.iter_child_nodes(node)) if list(ast.iter_child_nodes(node)) else d + 1
        children = list(ast.iter_child_nodes(node))
        return max((_depth(c, d) for c in children), default=d)

    max_depth = min(_depth(tree), 20)  # cap to avoid recursion blowup

    # Score: weighted combination
    score = min(100, (lines // 10) + (functions * 3) + (classes * 5) + (max_depth * 4))
    return ComplexityInfo(lines=lines, functions=functions, classes=classes,
                          max_depth=max_depth, score=score)


class ModelRouter:
    """
    Determines the right model for a given tool + file combination.
    Reads config from koda.toml [models] section.
    """

    def __init__(self, config_data: dict[str, Any] | None = None) -> None:
        from koda import config as cfg  # noqa: PLC0415
        # Handle both dict and ModelsConfig dataclass from config_v2
        raw = config_data
        if raw is None:
            full = cfg.get()
            models_obj = getattr(full, "models", None)
            if models_obj is not None and not isinstance(models_obj, dict):
                # ModelsConfig dataclass — convert to dict for uniform access
                raw = {
                    "default":    getattr(models_obj, "default",    ""),
                    "review":     getattr(models_obj, "review",     ""),
                    "profile":    getattr(models_obj, "profile",    ""),
                    "docgen":     getattr(models_obj, "docgen",     ""),
                    "path_rules": getattr(models_obj, "path_rules", []),
                    "complexity": getattr(models_obj, "complexity", {}),
                }
            else:
                raw = (full.get("models", default={}) if callable(getattr(full, "get", None))
                       else {}) or {}
        self._cfg = raw if isinstance(raw, dict) else {}

    def route(
        self,
        tool: str,
        filepath: Path | None = None,
        source: str | None = None,
        explicit_model: str | None = None,
    ) -> RoutingDecision:
        """
        Determine the model to use.
        Resolution order (first wins):
          1. Explicit --model flag / KODA_MODEL env
          2. Path-based rule match
          3. Complexity escalation
          4. Tool-specific model from config
          5. Global default from config
          6. Hardcoded tool defaults
          7. DEFAULT_MODEL constant
        """
        # 1. Explicit override
        explicit = explicit_model or os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL")
        if explicit:
            return RoutingDecision(model=explicit, reason="explicit override", tool=tool,
                                   filepath=str(filepath or ""))

        # 2. Path-based rules
        if filepath:
            for rule in self._cfg.get("path_rules", []):
                pattern = rule.get("pattern", "")
                if fnmatch.fnmatch(str(filepath), pattern) or \
                   fnmatch.fnmatch(filepath.name, pattern):
                    if rule.get("skip"):
                        return RoutingDecision(model="", reason=rule.get("reason", "skipped"),
                                               skip=True, tool=tool, filepath=str(filepath))
                    return RoutingDecision(
                        model=rule["model"],
                        reason=f"path rule: {pattern} — {rule.get('reason', '')}",
                        tool=tool, filepath=str(filepath),
                    )

        # 3. Complexity escalation
        if source and filepath:
            complexity_cfg = self._cfg.get("complexity", {})
            lines_thresh = complexity_cfg.get("lines_threshold", 300)
            fn_thresh    = complexity_cfg.get("functions_threshold", 20)
            escalate_to  = complexity_cfg.get("escalate_to", "")

            if escalate_to:
                info = _estimate_complexity(source)
                if info.lines >= lines_thresh or info.functions >= fn_thresh:
                    return RoutingDecision(
                        model=escalate_to,
                        reason=f"complexity escalation (lines={info.lines}, fns={info.functions})",
                        tool=tool, filepath=str(filepath),
                    )

        # 4. Tool-specific model from config
        tool_model = self._cfg.get(tool)
        if tool_model:
            return RoutingDecision(model=tool_model, reason=f"tool config [{tool}]",
                                   tool=tool, filepath=str(filepath or ""))

        # 5. Global default from config
        global_default = self._cfg.get("default")
        if global_default:
            return RoutingDecision(model=global_default, reason="global config default",
                                   tool=tool, filepath=str(filepath or ""))

        # 6. Hardcoded tool defaults
        tool_default = TOOL_DEFAULTS.get(tool)
        if tool_default:
            return RoutingDecision(model=tool_default, reason=f"built-in default for {tool}",
                                   tool=tool, filepath=str(filepath or ""))

        # 7. Final fallback
        return RoutingDecision(model=DEFAULT_MODEL, reason="hardcoded fallback",
                               tool=tool, filepath=str(filepath or ""))

    def complexity(self, source: str) -> ComplexityInfo:
        return _estimate_complexity(source)


_router: ModelRouter | None = None

def get_router() -> ModelRouter:
    global _router
    if _router is None:
        _router = ModelRouter()
    return _router

def reset() -> None:
    global _router
    _router = None