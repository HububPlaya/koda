"""
koda.rule_registry.fixtures
─────────────────────────────
Rule test fixture format for CI validation of rule packages.

Fixture file: tests/.koda-test.toml
Format:
  [[test]]
  rule_id = "sql-injection-risk"
  code    = '''cursor.execute("SELECT * FROM users WHERE id=" + user_id)'''
  expect  = "match"      # "match" or "no-match"
  language = "python"

  [[test]]
  rule_id = "sql-injection-risk"
  code    = '''cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'''
  expect  = "no-match"
  language = "python"

CLI:
  koda rules test ./my-rules/    # runs all fixtures in tests/*.koda-test.toml
"""
from __future__ import annotations

import logging
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


@dataclass
class TestFixture:
    rule_id:  str
    code:     str
    expect:   str          # "match" or "no-match"
    language: str = "python"
    note:     str = ""


@dataclass
class TestResult:
    fixture:  TestFixture
    passed:   bool
    got:      str          # "match" or "no-match" (actual)
    n_matches: int = 0
    error:    str = ""


def load_fixtures(fixture_dir: Path) -> list[TestFixture]:
    """Load all .koda-test.toml files from a directory."""
    fixtures = []
    pattern  = list(fixture_dir.glob("**/*.koda-test.toml"))

    for fp in pattern:
        try:
            import tomllib  # Python 3.11+  # noqa: PLC0415
        except ImportError:
            try:
                import tomli as tomllib  # type: ignore  # noqa: PLC0415
            except ImportError:
                # Fallback: simple TOML parser for basic cases
                tomllib = None

        if tomllib is None:
            log.warning("tomllib not available — install tomli for Python <3.11")
            continue

        try:
            data = tomllib.loads(fp.read_text())
            for test in data.get("test", []):
                fixtures.append(TestFixture(
                    rule_id  = test.get("rule_id", ""),
                    code     = test.get("code", ""),
                    expect   = test.get("expect", "match"),
                    language = test.get("language", "python"),
                    note     = test.get("note", ""),
                ))
        except Exception as exc:
            log.warning("Failed to load fixture %s: %s", fp, exc)

    return fixtures


def run_fixtures(
    fixtures: list[TestFixture],
    rules_dir: Path,
) -> list[TestResult]:
    """Run fixtures against rules in rules_dir. Returns list of TestResult."""
    ext_map = {
        "python": "py", "javascript": "js", "typescript": "ts",
        "go": "go", "rust": "rs", "java": "java", "ruby": "rb",
    }
    results = []

    for fixture in fixtures:
        ext  = ext_map.get(fixture.language, "py")
        with tempfile.TemporaryDirectory() as d:
            code_file = Path(d) / f"test.{ext}"
            code_file.write_text(fixture.code)

            try:
                r = subprocess.run(
                    ["semgrep", "--config", str(rules_dir),
                     "--json", "--no-git-ignore", str(code_file)],
                    capture_output=True, text=True, timeout=15,
                )
                import json  # noqa: PLC0415
                data      = json.loads(r.stdout) if r.stdout.strip() else {}
                matches   = [
                    m for m in data.get("results", [])
                    if fixture.rule_id in m.get("check_id", "")
                ] if fixture.rule_id else data.get("results", [])

                n_matches = len(matches)
                got       = "match" if n_matches > 0 else "no-match"
                passed    = got == fixture.expect

                results.append(TestResult(
                    fixture=fixture, passed=passed, got=got, n_matches=n_matches,
                ))
            except FileNotFoundError:
                results.append(TestResult(
                    fixture=fixture, passed=False, got="error",
                    error="semgrep not found: pip install semgrep",
                ))
            except Exception as exc:
                results.append(TestResult(
                    fixture=fixture, passed=False, got="error", error=str(exc),
                ))

    return results