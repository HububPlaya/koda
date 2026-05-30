"""
koda query analyzer
─────────────────────
Instruments SQLAlchemy's event system to capture every query executed
during a block of code, then detects N+1 patterns, flags slow queries,
and sends the full log to Claude for analysis.

Usage (context manager):
    from koda.query_analyzer import analyze_queries

    with analyze_queries(engine, slow_threshold_ms=50):
        # your ORM calls here
        users = session.query(User).all()
        for u in users:
            _ = u.posts  # <- N+1 detected

Usage (decorator):
    from koda.query_analyzer import track_queries

    @track_queries(engine)
    def load_dashboard(session):
        ...
"""

from __future__ import annotations

import re
import textwrap
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import wraps
from typing import Any, Callable, Generator, TypeVar

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from rich import box
# SQLAlchemy imported lazily — only needed when instrument() is called
# pip install koda[sqlalchemy] or pip install sqlalchemy

from koda.ai import ask

console = Console()
F = TypeVar("F", bound=Callable[..., Any])

SYSTEM = """\
You are a database performance expert specialising in SQLAlchemy and SQL optimisation.
Given a query execution log, identify:

1. **N+1 Query Patterns** — repeated similar queries inside a loop; suggest eager loading fixes (joinedload, selectinload).
2. **Slow Queries** — queries over the threshold; suggest indexes or query rewrites.
3. **Redundant Queries** — identical queries executed multiple times; suggest caching or restructuring.
4. **General Recommendations** — any other improvements.

Respond in clean markdown with specific SQLAlchemy code examples where applicable.
"""

_NORMALIZE_RE = re.compile(r"(\bIN\s*\()([^)]+)(\))", re.IGNORECASE)


def _normalize(sql: str) -> str:
    """Strip literal values for pattern matching."""
    sql = re.sub(r"'[^']*'", "?", sql)
    sql = re.sub(r"\b\d+\b", "?", sql)
    sql = _NORMALIZE_RE.sub(r"\1…\3", sql)
    return " ".join(sql.split())


@dataclass
class QueryRecord:
    sql: str
    params: Any
    duration_ms: float
    normalized: str = field(init=False)

    def __post_init__(self) -> None:
        self.normalized = _normalize(self.sql)


class QueryCollector:
    def __init__(self, slow_threshold_ms: float = 100.0) -> None:
        self.slow_threshold_ms = slow_threshold_ms
        self.records: list[QueryRecord] = []
        self._start: float = 0.0

    def before_cursor_execute(
        self, conn: Any, cursor: Any, statement: str,
        parameters: Any, context: Any, executemany: bool
    ) -> None:
        conn.info["query_start"] = time.perf_counter()

    def after_cursor_execute(
        self, conn: Any, cursor: Any, statement: str,
        parameters: Any, context: Any, executemany: bool
    ) -> None:
        elapsed = (time.perf_counter() - conn.info.get("query_start", time.perf_counter())) * 1000
        self.records.append(QueryRecord(sql=statement, params=parameters, duration_ms=elapsed))

    def attach(self, engine: Engine) -> None:
        event.listen(engine, "before_cursor_execute", self.before_cursor_execute)
        event.listen(engine, "after_cursor_execute", self.after_cursor_execute)

    def detach(self, engine: Engine) -> None:
        event.remove(engine, "before_cursor_execute", self.before_cursor_execute)
        event.remove(engine, "after_cursor_execute", self.after_cursor_execute)

    # ── Analysis ──────────────────────────────────────────────────────────────

    def n_plus_one_candidates(self) -> list[tuple[str, int]]:
        counts = Counter(r.normalized for r in self.records)
        return [(sql, n) for sql, n in counts.items() if n >= 3]

    def slow_queries(self) -> list[QueryRecord]:
        return [r for r in self.records if r.duration_ms >= self.slow_threshold_ms]

    def render_report(self) -> None:
        total = len(self.records)
        total_ms = sum(r.duration_ms for r in self.records)

        console.rule("[bold]koda query analyzer[/bold]")
        console.print(f"  {total} queries  ·  {total_ms:.1f}ms total\n")

        # Query log table
        table = Table(box=box.SIMPLE, show_header=True, header_style="bold dim")
        table.add_column("#", justify="right", width=4)
        table.add_column("ms", justify="right", width=8)
        table.add_column("SQL (truncated)")

        for i, r in enumerate(self.records, 1):
            slow = r.duration_ms >= self.slow_threshold_ms
            ms_str = f"[red]{r.duration_ms:.1f}[/red]" if slow else f"{r.duration_ms:.1f}"
            sql_preview = r.sql.replace("\n", " ")[:90]
            table.add_row(str(i), ms_str, sql_preview)

        console.print(Panel(table, title="Query Log", border_style="dim"))

        # N+1 callouts
        n1 = self.n_plus_one_candidates()
        if n1:
            console.print("[bold red]⚠  Possible N+1 patterns detected:[/bold red]")
            for sql, count in n1:
                console.print(f"  [yellow]{count}×[/yellow]  {sql[:80]}")
            console.print()

    def ai_report(self) -> str:
        log_lines = "\n".join(
            f"[{i+1}] {r.duration_ms:.1f}ms  {r.sql[:200]}"
            for i, r in enumerate(self.records)
        )
        n1 = self.n_plus_one_candidates()
        slow = self.slow_queries()

        prompt = textwrap.dedent(f"""
            Query log ({len(self.records)} queries, slow threshold={self.slow_threshold_ms}ms):

            {log_lines}

            N+1 candidates (normalized SQL → count):
            {chr(10).join(f"  {n}×  {s}" for s, n in n1) or '  None detected'}

            Slow queries (>{self.slow_threshold_ms}ms):
            {chr(10).join(f"  {r.duration_ms:.1f}ms  {r.sql[:150]}" for r in slow) or '  None'}
        """).strip()

        return ask(SYSTEM, prompt)


@contextmanager
def analyze_queries(
    engine: Engine,
    slow_threshold_ms: float = 100.0,
    ai: bool = True,
) -> Generator[QueryCollector, None, None]:
    """Context manager: collect queries, then render report + AI suggestions."""
    collector = QueryCollector(slow_threshold_ms=slow_threshold_ms)
    collector.attach(engine)
    try:
        yield collector
    finally:
        collector.detach(engine)
        collector.render_report()
        if ai:
            console.print("[dim]Fetching AI analysis …[/dim]")
            suggestions = collector.ai_report()
            console.print(
                Panel(
                    Markdown(suggestions),
                    title="[bold cyan]AI Recommendations[/bold cyan]",
                    border_style="cyan",
                )
            )


def track_queries(engine: Engine, slow_threshold_ms: float = 100.0) -> Callable[[F], F]:
    """Decorator: wrap a function with query analysis."""
    def decorator(func: F) -> F:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            with analyze_queries(engine, slow_threshold_ms=slow_threshold_ms):
                return func(*args, **kwargs)
        return wrapper  # type: ignore[return-value]
    return decorator


# ── EXPLAIN ANALYZE integration ───────────────────────────────────────────────

SYSTEM_EXPLAIN = """\
You are a database performance expert. Given the output of EXPLAIN ANALYZE
for a slow SQL query, provide:

## Query Plan Analysis
What the planner is doing and why it's slow.

## Root Cause
The specific bottleneck (seq scan, nested loop, missing index, etc.).

## Index Recommendations
Specific CREATE INDEX statements that would help, with column order rationale.

## Query Rewrite
If the query itself can be improved, show the rewritten version.
"""


def explain_analyze(engine: Any, sql: str, params: Any = None) -> dict:
    """
    Run EXPLAIN ANALYZE on a query and get AI recommendations.
    Works with PostgreSQL and SQLite (limited EXPLAIN support).
    """
    from sqlalchemy import text  # noqa: PLC0415

    try:
        dialect = engine.dialect.name
        if dialect == "postgresql":
            explain_sql = f"EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) {sql}"
        elif dialect == "sqlite":
            explain_sql = f"EXPLAIN QUERY PLAN {sql}"
        else:
            explain_sql = f"EXPLAIN {sql}"

        with engine.connect() as conn:
            result = conn.execute(text(explain_sql), params or {})
            plan   = "\n".join(str(row[0]) for row in result)

    except Exception as exc:
        plan = f"EXPLAIN failed: {exc}"

    prompt = f"Query:\n{sql}\n\nQuery Plan:\n{plan}"
    analysis = ask(SYSTEM_EXPLAIN, prompt)

    from rich.console import Console as RC  # noqa: PLC0415
    from rich.markdown import Markdown as RM  # noqa: PLC0415
    from rich.panel import Panel as RP  # noqa: PLC0415
    RC().print(RP(RM(analysis), title="[bold]EXPLAIN ANALYZE[/bold]", border_style="yellow"))

    return {"sql": sql, "plan": plan, "analysis": analysis}


def suggest_indexes(engine: Any, slow_queries: list[str]) -> list[str]:
    """
    Analyze slow queries and suggest CREATE INDEX statements.
    """
    SYSTEM_INDEX = """\
You are a database indexing expert.
Given a list of slow SQL queries, generate specific CREATE INDEX statements.
Output ONLY valid SQL CREATE INDEX statements, one per line, with comments.
No explanation, no markdown.
"""
    prompt = "Slow queries:\n" + "\n".join(f"  {i+1}. {q}" for i, q in enumerate(slow_queries))

    try:
        raw = ask(SYSTEM_INDEX, prompt)
        statements = [line.strip() for line in raw.splitlines()
                      if line.strip().upper().startswith(("CREATE INDEX","CREATE UNIQUE INDEX","--"))]
        return statements
    except Exception:
        return []