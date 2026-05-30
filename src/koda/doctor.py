"""
koda.doctor
───────────
Diagnostic command — `koda doctor` verifies your setup end-to-end.

Checks (each wrapped in try/except so one failure doesn't abort the rest):
  • Python version >= 3.10
  • AI backend reachable (makes one test call)
  • koda.toml valid (if present)
  • Git repo detected
  • Cache directory writable
  • Store database accessible
  • Budget remaining (if configured)
  • Optional dependencies (semgrep, ruff, etc.)
  • Semgrep available

Each check is its own function so they can be tested independently.
"""
from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

from rich.console import Console as _Console  # noqa: E402
console = _Console()  # module-level — patchable in tests



def _check(category: str, fn, table=None, checks=None) -> tuple[bool, str]:
    """
    Run a single health check function.
    fn() must return (ok: bool, detail: str).
    Wraps in try/except so one failure doesn't abort the rest.
    Returns (ok, detail) tuple.
    If table and checks are provided, also adds to table (used by run_doctor()).
    """
    try:
        ok, detail = fn()
    except Exception as exc:
        ok, detail = False, str(exc)[:80]
    if table is not None:
        icon = "[green]✓[/green]" if ok else "[red]✗[/red]"
        table.add_row(category, "", icon, detail)
    if checks is not None:
        checks.append({"ok": ok, "detail": detail})
    return ok, detail


# ── Per-system health check functions ────────────────────────────────────────
# Each returns (ok: bool, detail: str).
# Signatures are identical so they can be called uniformly in run_doctor().

def check_python() -> tuple[bool, str]:
    """Check Python version >= 3.10."""
    v = sys.version_info
    if v < (3, 10):
        return False, f"Python {v.major}.{v.minor} is too old. koda requires 3.10+"
    return True, f"Python {v.major}.{v.minor}.{v.micro}"


def check_backend(backend_name: str | None = None) -> tuple[bool, str]:
    """Check the AI backend is configured and can accept a request."""
    try:
        from koda.ai import get_backend, set_backend  # noqa: PLC0415
        if backend_name:
            os.environ["KODA_BACKEND"] = backend_name
        b = get_backend()
        name = type(b).__name__.replace("Backend", "")
        # Try a minimal test call (catch all errors gracefully)
        try:
            resp = b.ask("You are a test.", "Reply: OK", max_tokens=5, timeout=10)
            return True, f"{name}: {resp.strip()[:30]!r}"
        except Exception as exc:
            return False, f"{name}: {exc}"
    except Exception as exc:
        return False, str(exc)


def check_config() -> tuple[bool, str]:
    """Check koda.toml (or legacy devai.toml) is valid if present."""
    try:
        for name in ["koda.toml", "devai.toml"]:
            p = Path(name)
            if p.exists():
                from koda.config import load, reset  # noqa: PLC0415
                reset()
                load()
                return True, f"{name} valid"
        return True, "No koda.toml — using defaults"
    except Exception as exc:
        return False, str(exc)[:80]


def check_git() -> tuple[bool, str]:
    """Check we're inside a git repository."""
    import subprocess  # noqa: PLC0415
    try:
        r = subprocess.run(["git", "rev-parse", "--show-toplevel"],
                           capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            return True, Path(r.stdout.strip()).name
        return False, "Not a git repo (koda works but git features disabled)"
    except FileNotFoundError:
        return False, "git not found"


def check_cache() -> tuple[bool, str]:
    """Check the cache directory is writable."""
    import tempfile  # noqa: PLC0415
    try:
        from koda.cache import get_cache  # noqa: PLC0415
        cache = get_cache()
        cache.set("__doctor_probe__", "x", "model", "ok")
        result = cache.get("__doctor_probe__", "x", "model")
        if result is not None:
            return True, "writable"
        return False, "Cache write succeeded but read returned nothing"
    except Exception as exc:
        return False, str(exc)[:80]


def check_store() -> tuple[bool, str]:
    """Check the findings store is accessible."""
    try:
        from koda.store import get_store  # noqa: PLC0415
        store = get_store()
        store.recent_runs(limit=1)
        return True, "accessible"
    except Exception as exc:
        return False, str(exc)[:80]


def check_budget() -> tuple[bool, str]:
    """Check remaining spend budget (if configured)."""
    try:
        from koda.budget import get_budget  # noqa: PLC0415
        b = get_budget()
        if b is None:
            return True, "No budget configured"
        remaining = b.remaining_today()
        if remaining <= 0:
            return False, f"Daily budget exhausted (${b.daily_limit:.2f} limit)"
        warn_pct = float(os.environ.get("KODA_BUDGET_WARN_PCT") or os.environ.get("DEVAI_BUDGET_WARN_PCT", "80")) / 100
        pct_used = 1 - remaining / b.daily_limit
        if pct_used >= warn_pct:
            return True, f"${remaining:.2f} remaining (⚠️  {pct_used*100:.0f}% used)"
        return True, f"${remaining:.2f} remaining"
    except Exception as exc:
        return False, str(exc)[:80]


def check_optional_deps() -> dict[str, tuple[bool, str]]:
    """
    Check optional dependencies. Returns dict[tool_name → (ok, detail)].
    Unlike other checks, this checks multiple tools at once.
    """
    results: dict[str, tuple[bool, str]] = {}
    tools = [
        ("ruff",    ["ruff", "--version"]),
        ("semgrep", ["semgrep", "--version"]),
        ("git",     ["git",    "--version"]),
    ]
    import subprocess  # noqa: PLC0415
    for name, cmd in tools:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                ver = (r.stdout + r.stderr).strip().split()[-1][:20]
                results[name] = (True, ver)
            else:
                results[name] = (False, "not found")
        except FileNotFoundError:
            results[name] = (False, "not installed")
        except Exception as exc:
            results[name] = (False, str(exc)[:40])
    return results


def check_semgrep() -> tuple[bool, str]:
    """Check semgrep is available (separate from optional_deps for visibility)."""
    import subprocess  # noqa: PLC0415
    try:
        r = subprocess.run(["semgrep", "--version"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            ver = r.stdout.strip().split()[-1]
            return True, f"semgrep {ver}"
        return False, "semgrep exited non-zero"
    except FileNotFoundError:
        return False, "not installed — pip install semgrep"
    except Exception as exc:
        log.debug("semgrep check: %s", exc)
        return False, str(exc)[:60]


# ── Orchestrator ─────────────────────────────────────────────────────────────

def run_doctor(
    backend: str | None = None,
    verbose: bool = False,
) -> bool:
    """
    Run all health checks and print a formatted summary table.
    Returns True if all checks pass, False if any fail.
    """
    from rich.table   import Table  # noqa: PLC0415
    from rich.console import Console  # noqa: PLC0415
    from rich         import box  # noqa: PLC0415

    console = Console()
    rows: list[tuple[str, str, str, str]] = []  # category, check, status, detail

    def add(category: str, name: str, ok: bool, detail: str) -> None:
        icon   = "[green]✓[/green]" if ok else "[red]✗[/red]"
        rows.append((category, name, icon, detail))

    # Run each check
    ok, detail = check_python()
    add("Python", "version ≥ 3.10", ok, detail)

    ok, detail = check_backend(backend)
    add("Backend", "reachable", ok, detail)

    ok, detail = check_config()
    add("Config", "koda.toml", ok, detail)

    ok, detail = check_git()
    add("Git", "repository", ok, detail)

    ok, detail = check_cache()
    add("Cache", "writable", ok, detail)

    ok, detail = check_store()
    add("Store", "accessible", ok, detail)

    ok, detail = check_budget()
    add("Budget", "remaining", ok, detail)

    tools = check_optional_deps()
    for tool_name, (tool_ok, tool_detail) in tools.items():
        add("Tools", tool_name, tool_ok, tool_detail)

    ok, detail = check_semgrep()
    add("Tools", "semgrep", ok, detail)

    # Render
    t = Table("Category", "Check", "Status", "Detail",
              box=box.SIMPLE, show_header=True, header_style="bold",
              title="[bold]koda doctor[/bold]")
    for row in rows:
        t.add_row(*row)
    console.print(t)

    n_pass = sum(1 for _, _, icon, _ in rows if "green" in icon)
    n_fail = sum(1 for _, _, icon, _ in rows if "red" in icon)

    if n_fail == 0:
        console.print(f"[green]✓ All {n_pass} check(s) passed.[/green]")
    else:
        console.print(f"[red]✗ {n_fail} check(s) failed, {n_pass} passed.[/red]")
        console.print("Fix the issues above and run [cyan]koda doctor[/cyan] again.")

    return n_fail == 0