#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# push_to_github.sh  —  koda
#
# Initialises the repo and pushes with clean, incremental conventional commits.
#
# Usage:
#   chmod +x push_to_github.sh
#   ./push_to_github.sh
# ─────────────────────────────────────────────────────────────────────────────

set -e

GITHUB_URL="https://github.com/YOUR_USERNAME/koda.git"
AUTHOR_NAME="Your Name"
AUTHOR_EMAIL="you@example.com"

echo "──────────────────────────────────────────"
echo "  koda → GitHub"
echo "──────────────────────────────────────────"

git config user.name  "$AUTHOR_NAME"
git config user.email "$AUTHOR_EMAIL"

git init
git branch -M main
git remote add origin "$GITHUB_URL"

# ── 1. Scaffold ───────────────────────────────────────────────────────────────
git add .gitignore pyproject.toml LICENSE
git commit -m "chore: init package scaffold

- pyproject.toml with hatchling build backend
- pytest11 entry-point for plugin auto-registration
- koda CLI entry-point
- MIT license"

# ── 2. Shared AI client ───────────────────────────────────────────────────────
git add src/koda/__init__.py src/koda/ai.py
git commit -m "feat(ai): add shared Anthropic client wrapper

Centralises model config (claude-sonnet-4), API key validation,
and single-turn ask() helper used by all modules."

# ── 3. Code reviewer ──────────────────────────────────────────────────────────
git add src/koda/reviewer/
git commit -m "feat(reviewer): add AI code review engine

- Walks files/directories by extension
- Prompts Claude for structured JSON findings (critical/warning/suggestion)
- Renders severity-ranked Rich table per file
- Handles malformed model output with JSON extraction fallback
- Outputs summary across all reviewed files"

# ── 4. pytest plugin ──────────────────────────────────────────────────────────
git add src/koda/pytest_plugin/
git commit -m "feat(pytest): add AI test-failure explanation plugin

Hooks into pytest_runtest_makereport. When --koda-explain is passed
and a test fails, ships the traceback to Claude and renders a Rich
panel with root cause, fix, and edge-case warnings."

# ── 5. Profiler ───────────────────────────────────────────────────────────────
git add src/koda/profiler/
git commit -m "feat(profiler): add cProfile wrapper with AI suggestions

- @profile decorator for functions
- profile_script() for CLI use
- Renders hotspot table via Rich
- Sends top-N functions to Claude for optimisation advice"

# ── 6. Query analyzer ─────────────────────────────────────────────────────────
git add src/koda/query_analyzer/
git commit -m "feat(queries): add SQLAlchemy N+1 and slow-query analyzer

- Attaches to SQLAlchemy engine via event.listen
- Normalises SQL to detect repeated parameterised queries (N+1)
- Flags queries over configurable ms threshold
- Context manager and decorator interfaces
- Sends full log to Claude for ORM-specific recommendations"

# ── 7. CLI ────────────────────────────────────────────────────────────────────
git add src/koda/cli.py
git commit -m "feat(cli): wire up Click CLI with review, profile, queries commands

  koda review <path> [--ext] [--json-out]
  koda profile <script> [--top] [--args]
  koda queries <script> [--db-url] [--slow-ms]"

# ── 8. Tests ──────────────────────────────────────────────────────────────────
git add tests/
git commit -m "test: add unit tests for all modules

- Reviewer: severity sort, JSON fallback parsing
- Profiler: decorator return value, stats formatting
- Query analyzer: N+1 detection, slow query detection, no false positives
- Plugin: hook registration
- CLI: command availability via Click test runner"

# ── 9. Docs ───────────────────────────────────────────────────────────────────
git add README.md
git commit -m "docs: add README with full usage guide

Covers installation, all four commands with example output,
project structure, dev setup, and requirements."

# ── Push ──────────────────────────────────────────────────────────────────────
echo ""
echo "Pushing to GitHub …"
git push -u origin main

echo ""
echo "✓ Done! Visit: $GITHUB_URL"
