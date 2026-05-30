"""
koda pytest plugin
───────────────────
Hooks into pytest's reporting pipeline. When a test fails, it ships the
traceback + assertion diff to Claude and prints a structured explanation
directly in the terminal output.

Activate automatically via the `pytest11` entry-point, or explicitly:
    pytest --koda-explain
"""

from __future__ import annotations

import textwrap
from typing import Generator

import pytest
from _pytest.reports import TestReport
from _pytest.terminal import TerminalReporter
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel

from koda.ai import ask

console = Console()

SYSTEM = """\
You are an expert Python engineer helping a developer understand why their test failed.
Given a pytest failure report, respond with:

1. **Root Cause** — one sentence explaining the actual bug
2. **Why the test caught it** — what invariant the test was checking
3. **Fix** — a minimal code snippet or clear instruction to resolve it
4. **Watch out for** — any related edge cases or gotchas

Be concise. Use markdown. Do not repeat the traceback back to the user.
"""


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("koda")
    group.addoption(
        "--koda-explain",
        action="store_true",
        default=False,
        help="Use AI to explain test failures after the run.",
    )


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "koda: mark test for enhanced AI failure explanation"
    )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo
) -> Generator[None, None, None]:
    outcome = yield
    report: TestReport = outcome.get_result()

    if (
        report.when == "call"
        and report.failed
        and item.config.getoption("--koda-explain", default=False)
    ):
        _explain_failure(item, report)


def _explain_failure(item: pytest.Item, report: TestReport) -> None:
    longrepr = str(report.longrepr) if report.longrepr else "No traceback available."
    prompt = textwrap.dedent(f"""
        Test name: {item.nodeid}

        Failure output:
        {longrepr}
    """).strip()

    try:
        explanation = ask(SYSTEM, prompt)
        console.print()
        console.print(
            Panel(
                Markdown(explanation),
                title=f"[bold red]koda[/bold red] · [yellow]{item.nodeid}[/yellow]",
                border_style="red",
                padding=(1, 2),
            )
        )
    except Exception as exc:  # noqa: BLE001
        console.print(f"[dim]koda: could not fetch explanation — {exc}[/dim]")