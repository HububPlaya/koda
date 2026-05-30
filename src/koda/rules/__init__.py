"""
koda.rules
───────────
Two-layer rule system:

Layer 1 — Static rules (zero API cost, instant)
  Run before AI analysis. AST/regex-based checks that always apply.
  Built-ins: function length, file length, forbidden imports, complexity.
  User-defined: regex patterns, import checks, naming conventions.

Layer 2 — AI rule prompts (injected into system message)
  Custom instructions appended to the AI reviewer's system prompt.
  Allow teams to encode domain-specific rules like:
  "Always flag direct DB queries outside the repository layer"
  "Mark any hardcoded URL as a warning"

koda.toml:
    [[rules.static]]
    name     = "function-too-long"
    type     = "max_function_lines"
    max      = 50
    severity = "warning"

    [[rules.static]]
    name     = "forbidden-import"
    type     = "forbidden_import"
    imports  = ["pickle", "eval"]
    severity = "critical"

    [[rules.static]]
    name    = "no-print-in-src"
    type    = "regex"
    pattern = "^\\s*print\\("
    paths   = ["src/**"]
    severity = "suggestion"

    [[rules.ai]]
    name   = "repo-pattern"
    prompt = "Flag any direct database query (e.g. session.execute, cursor.execute) outside of files named *repository.py or *repo.py as a critical finding."

    [[rules.ai]]
    name   = "no-hardcoded-urls"
    prompt = "Flag any hardcoded http:// or https:// URL string literal as a warning."
"""

from __future__ import annotations

import logging
log = logging.getLogger(__name__)
import ast
import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class RuleFinding:
    rule_name: str
    severity: str
    line: int | None
    title: str
    detail: str


# ── Static rule implementations ───────────────────────────────────────────────

def _rule_max_function_lines(source: str, config: dict) -> list[RuleFinding]:
    max_lines = config.get("max", 50)
    severity  = config.get("severity", "warning")
    findings  = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            length = (node.end_lineno or node.lineno) - node.lineno
            if length > max_lines:
                findings.append(RuleFinding(
                    rule_name=config.get("name", "function-too-long"),
                    severity=severity,
                    line=node.lineno,
                    title=f"Function '{node.name}' too long ({length} lines)",
                    detail=f"Function has {length} lines; limit is {max_lines}. "
                           "Consider breaking it into smaller functions.",
                ))
    return findings


def _rule_max_file_lines(source: str, config: dict) -> list[RuleFinding]:
    max_lines = config.get("max", 500)
    severity  = config.get("severity", "warning")
    count = source.count("\n") + 1
    if count > max_lines:
        return [RuleFinding(
            rule_name=config.get("name", "file-too-long"),
            severity=severity,
            line=None,
            title=f"File too long ({count} lines)",
            detail=f"File has {count} lines; limit is {max_lines}. "
                   "Consider splitting into multiple modules.",
        )]
    return []


def _rule_forbidden_import(source: str, config: dict) -> list[RuleFinding]:
    forbidden = config.get("imports", [])
    severity  = config.get("severity", "critical")
    findings  = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in forbidden or alias.name.split(".")[0] in forbidden:
                    findings.append(RuleFinding(
                        rule_name=config.get("name", "forbidden-import"),
                        severity=severity,
                        line=node.lineno,
                        title=f"Forbidden import: {alias.name}",
                        detail=f"Import of '{alias.name}' is not allowed by team rules. "
                               f"Reason: {config.get('reason', 'see koda.toml')}",
                    ))
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module in forbidden or module.split(".")[0] in forbidden:
                findings.append(RuleFinding(
                    rule_name=config.get("name", "forbidden-import"),
                    severity=severity,
                    line=node.lineno,
                    title=f"Forbidden import: {module}",
                    detail=f"Import from '{module}' is not allowed by team rules.",
                ))
    return findings


def _rule_regex(source: str, config: dict, filepath: Path | None = None) -> list[RuleFinding]:
    pattern  = config.get("pattern", "")
    severity = config.get("severity", "warning")
    paths    = config.get("paths", [])
    findings = []

    if paths and filepath:
        if not any(fnmatch.fnmatch(str(filepath), p) for p in paths):
            return []

    if not pattern:
        return []

    compiled = re.compile(pattern)
    for i, line in enumerate(source.splitlines(), 1):
        if compiled.search(line):
            findings.append(RuleFinding(
                rule_name=config.get("name", "regex-rule"),
                severity=severity,
                line=i,
                title=config.get("title", f"Pattern match: {pattern[:40]}"),
                detail=config.get("detail", f"Line matches rule '{config.get('name', 'regex')}': {pattern}"),
            ))
    return findings


def _rule_max_complexity(source: str, config: dict) -> list[RuleFinding]:
    max_score = config.get("max_score", 70)
    severity  = config.get("severity", "warning")
    from koda.routing import _estimate_complexity
    info = _estimate_complexity(source)
    if info.score > max_score:
        return [RuleFinding(
            rule_name=config.get("name", "high-complexity"),
            severity=severity,
            line=None,
            title=f"High complexity (score: {info.score})",
            detail=f"Complexity score {info.score} exceeds threshold {max_score}. "
                   f"File has {info.lines} lines, {info.functions} functions, "
                   f"max nesting depth {info.max_depth}.",
        )]
    return []


_STATIC_HANDLERS = {
    "max_function_lines": _rule_max_function_lines,
    "max_file_lines":     _rule_max_file_lines,
    "forbidden_import":   _rule_forbidden_import,
    "regex":              _rule_regex,
    "max_complexity":     _rule_max_complexity,
}

# ── Built-in sensible defaults (always run unless disabled) ───────────────────

BUILTIN_RULES: list[dict] = [
    {"name": "function-too-long",  "type": "max_function_lines", "max": 100, "severity": "suggestion", "_builtin": True},
    {"name": "file-too-long",      "type": "max_file_lines",      "max": 800, "severity": "suggestion", "_builtin": True},
]


class RuleEngine:
    """
    Runs static rules and collects AI rule prompts.
    Integrated into the reviewer pipeline so static rules run for free
    before any API call, and AI rules get injected into the system prompt.
    """

    def __init__(self, rules_config: list[dict] | None = None,
                 ai_rules_config: list[dict] | None = None,
                 disabled: list[str] | None = None) -> None:
        self._static_rules  = rules_config or []
        self._ai_rules      = ai_rules_config or []
        self._disabled      = set(disabled or [])

        # Always include builtins unless explicitly disabled
        for rule in BUILTIN_RULES:
            if rule["name"] not in self._disabled:
                if not any(r["name"] == rule["name"] for r in self._static_rules):
                    self._static_rules.append(rule)

    def run_static(self, source: str, filepath: Path | None = None) -> list[RuleFinding]:
        """Run all static rules and return findings."""
        findings = []
        for rule_cfg in self._static_rules:
            if rule_cfg.get("name") in self._disabled:
                continue
            handler = _STATIC_HANDLERS.get(rule_cfg.get("type", ""))
            if handler is None:
                continue
            try:
                # regex handler takes optional filepath
                if rule_cfg.get("type") == "regex":
                    findings.extend(handler(source, rule_cfg, filepath))
                else:
                    findings.extend(handler(source, rule_cfg))
            except Exception as exc:
                log.debug("Suppressed at __init__.py:235: %s", exc)
        return findings

    def ai_system_addendum(self) -> str:
        """Return additional instructions to append to the AI system prompt."""
        if not self._ai_rules:
            return ""
        lines = ["\n\nAdditional team rules to enforce:"]
        for rule in self._ai_rules:
            if rule.get("name") not in self._disabled:
                lines.append(f"- {rule['prompt']}")
        return "\n".join(lines)

    @classmethod
    def from_config(cls) -> "RuleEngine":
        from koda import config as cfg  # noqa: PLC0415
        conf = cfg.get()
        static   = conf.get("rules", "static", default=[])
        ai_rules = conf.get("rules", "ai",     default=[])
        disabled = conf.get("rules", "disabled", default=[])
        return cls(rules_config=static, ai_rules_config=ai_rules, disabled=disabled)


_engine: RuleEngine | None = None

def get_engine() -> RuleEngine:
    global _engine
    if _engine is None:
        _engine = RuleEngine.from_config()
    return _engine

def reset() -> None:
    global _engine
    _engine = None