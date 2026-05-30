"""
koda.budget
────────────
Token spending budgets with hard caps and real spend tracking.

koda.toml:
    [budget]
    daily_usd    = 5.00     # hard cap per day
    weekly_usd   = 20.00    # hard cap per week
    warn_at_pct  = 80       # warn when 80% spent
    per_run_usd  = 1.00     # hard cap per single run
    track_actual = true     # record real token usage from API responses

Environment:
    KODA_BUDGET_DAILY_USD
    KODA_BUDGET_WEEKLY_USD
    KODA_BUDGET_PER_RUN_USD

Usage:
    from koda.budget import BudgetGuard
    guard = BudgetGuard()
    guard.check_estimate(estimate)        # raises BudgetExceeded if over cap
    guard.record_actual(tokens_in, tokens_out, model)  # track real spend
    guard.status()                        # current spend vs budget
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from koda.cost import PRICING


class BudgetExceeded(RuntimeError):
    """Raised when a budget cap would be breached."""
    def __init__(self, msg: str, budget: float, spent: float, estimated: float) -> None:
        super().__init__(msg)
        self.budget    = budget
        self.spent     = spent
        self.estimated = estimated


@dataclass
class BudgetStatus:
    daily_budget:   float | None
    daily_spent:    float
    weekly_budget:  float | None
    weekly_spent:   float
    per_run_budget: float | None
    warn_at_pct:    int

    @property
    def daily_remaining(self) -> float | None:
        return None if self.daily_budget is None else max(0, self.daily_budget - self.daily_spent)

    @property
    def weekly_remaining(self) -> float | None:
        return None if self.weekly_budget is None else max(0, self.weekly_budget - self.weekly_spent)

    @property
    def daily_pct(self) -> float | None:
        if not self.daily_budget:
            return None
        return min(100.0, (self.daily_spent / self.daily_budget) * 100)

    @property
    def weekly_pct(self) -> float | None:
        if not self.weekly_budget:
            return None
        return min(100.0, (self.weekly_spent / self.weekly_budget) * 100)


class BudgetStore:
    """SQLite ledger for actual spend tracking."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or Path(".koda_store") / "budget.db"
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._con  = sqlite3.connect(str(self._path), check_same_thread=False)
        self._migrate()

    def _migrate(self) -> None:
        self._con.executescript("""
            CREATE TABLE IF NOT EXISTS spend (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ts         TEXT NOT NULL,
                model      TEXT NOT NULL,
                tool       TEXT,
                input_tokens  INTEGER DEFAULT 0,
                output_tokens INTEGER DEFAULT 0,
                cost_usd      REAL    DEFAULT 0.0
            );
            CREATE INDEX IF NOT EXISTS idx_spend_ts ON spend(ts);
        """)
        self._con.commit()

    def record(self, model: str, input_tokens: int, output_tokens: int,
               tool: str = "", cost_usd: float | None = None) -> None:
        if cost_usd is None:
            in_p, out_p = PRICING.get(model, (5.0, 15.0))
            cost_usd = (input_tokens / 1_000_000) * in_p + (output_tokens / 1_000_000) * out_p
        self._con.execute(
            "INSERT INTO spend (ts, model, tool, input_tokens, output_tokens, cost_usd) VALUES (?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), model, tool, input_tokens, output_tokens, cost_usd),
        )
        self._con.commit()

    def spent_since(self, since: datetime) -> float:
        row = self._con.execute(
            "SELECT COALESCE(SUM(cost_usd), 0) FROM spend WHERE ts >= ?",
            (since.isoformat(),),
        ).fetchone()
        return float(row[0])

    def daily_spent(self) -> float:
        since = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        return self.spent_since(since)

    def weekly_spent(self) -> float:
        now   = datetime.now(timezone.utc)
        since = now - timedelta(days=now.weekday())
        since = since.replace(hour=0, minute=0, second=0, microsecond=0)
        return self.spent_since(since)

    def history(self, days: int = 7) -> list[dict]:
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        rows  = self._con.execute(
            "SELECT date(ts) as day, SUM(cost_usd) as total, SUM(input_tokens) as input_tok, "
            "SUM(output_tokens) as output_tok FROM spend WHERE ts >= ? GROUP BY day ORDER BY day",
            (since,),
        ).fetchall()
        return [{"day": r[0], "cost_usd": round(r[1], 6),
                 "input_tokens": r[2], "output_tokens": r[3]} for r in rows]

    def by_model(self, days: int = 30) -> list[dict]:
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        rows  = self._con.execute(
            "SELECT model, SUM(cost_usd) as total, COUNT(*) as calls FROM spend WHERE ts >= ? GROUP BY model ORDER BY total DESC",
            (since,),
        ).fetchall()
        return [{"model": r[0], "cost_usd": round(r[1], 6), "calls": r[2]} for r in rows]

    def close(self) -> None:
        self._con.close()


class BudgetGuard:
    """
    Enforces spending budgets before and after AI calls.

    Usage pattern:
        guard = BudgetGuard()

        # Before a run — raises BudgetExceeded if estimate would breach cap
        guard.check_estimate(cost_estimate)

        # During run — wrap each AI call to track actual tokens
        response = backend.ask(system, user)
        guard.record_actual(input_tokens=500, output_tokens=200, model="claude-sonnet-4-20250514")

        # Anytime — check current status
        status = guard.status()
    """

    def __init__(self, config: dict | None = None) -> None:
        from koda import config as cfg  # noqa: PLC0415

        # Resolve budget config — handles dict, BudgetConfig dataclass, or full Config
        raw = config
        if raw is None:
            full_conf = cfg.get()
            # config_v2 returns a Config with .budget attribute (BudgetConfig dataclass)
            budget_obj = getattr(full_conf, "budget", None)
            if budget_obj is not None and not isinstance(budget_obj, dict):
                raw = budget_obj  # BudgetConfig dataclass
            else:
                raw = (full_conf.get("budget", default={}) if callable(getattr(full_conf, "get", None))
                       else {})

        def _val(key: str, default: float) -> float:
            if isinstance(raw, dict):
                return float(raw.get(key, default) or default)
            return float(getattr(raw, key, default) or default)

        self.daily_budget   = float(os.environ.get("KODA_BUDGET_DAILY_USD") or os.environ.get("DEVAI_BUDGET_DAILY_USD",  _val("daily_usd",   0))) or None
        self.weekly_budget  = float(os.environ.get("KODA_BUDGET_WEEKLY_USD") or os.environ.get("DEVAI_BUDGET_WEEKLY_USD", _val("weekly_usd",  0))) or None
        self.per_run_budget = float(os.environ.get("KODA_BUDGET_PER_RUN_USD") or os.environ.get("DEVAI_BUDGET_PER_RUN_USD",_val("per_run_usd", 0))) or None
        self.warn_at_pct    = int(_val("warn_at_pct", 80))
        self._run_spend     = 0.0
        track = bool(getattr(raw, "track_actual", True) if not isinstance(raw, dict)
                     else raw.get("track_actual", True))
        self._store = BudgetStore() if track else None

    def check_estimate(self, estimate: Any, tool: str = "review") -> None:
        """Raise BudgetExceeded if estimate would breach any cap. Warn at warn_at_pct."""
        from rich.console import Console  # noqa: PLC0415
        console = Console()
        # Use effective cost (subtracts cache hits — they are not charged)
        cost = getattr(estimate, "effective_cost_usd",
                       getattr(estimate, "total_cost_usd", 0))

        if self.per_run_budget and cost > self.per_run_budget:
            raise BudgetExceeded(
                f"Estimated cost ${cost:.4f} exceeds per-run budget ${self.per_run_budget:.2f}. "
                f"Use --estimate to review, then adjust scope or raise budget in koda.toml.",
                budget=self.per_run_budget, spent=0, estimated=cost,
            )

        if self._store:
            daily  = self._store.daily_spent()
            weekly = self._store.weekly_spent()

            if self.daily_budget:
                remaining = self.daily_budget - daily
                if cost > remaining:
                    raise BudgetExceeded(
                        f"Estimated cost ${cost:.4f} would exceed daily budget ${self.daily_budget:.2f} "
                        f"(${daily:.4f} already spent today, ${remaining:.4f} remaining).",
                        budget=self.daily_budget, spent=daily, estimated=cost,
                    )
                pct = ((daily + cost) / self.daily_budget) * 100
                if pct >= self.warn_at_pct:
                    console.print(f"[yellow]⚠ Budget warning: this run will bring daily spend to "
                                  f"${daily+cost:.4f} / ${self.daily_budget:.2f} ({pct:.0f}%)[/yellow]")

            if self.weekly_budget:
                remaining = self.weekly_budget - weekly
                if cost > remaining:
                    raise BudgetExceeded(
                        f"Estimated cost ${cost:.4f} would exceed weekly budget ${self.weekly_budget:.2f}.",
                        budget=self.weekly_budget, spent=weekly, estimated=cost,
                    )

    def record_actual(self, input_tokens: int, output_tokens: int,
                      model: str, tool: str = "") -> float:
        """Record actual token usage. Returns cost in USD."""
        in_p, out_p = PRICING.get(model, (5.0, 15.0))
        cost = (input_tokens / 1_000_000) * in_p + (output_tokens / 1_000_000) * out_p
        self._run_spend += cost
        if self._store:
            self._store.record(model, input_tokens, output_tokens, tool, cost)

        # Check if we've blown the per-run budget mid-run
        if self.per_run_budget and self._run_spend > self.per_run_budget * 1.1:
            from rich.console import Console
            Console().print(f"[red]⚠ Per-run spend ${self._run_spend:.4f} exceeded budget "
                            f"${self.per_run_budget:.2f} — consider stopping.[/red]")
        return cost

    def status(self) -> BudgetStatus:
        daily_spent  = self._store.daily_spent()  if self._store else 0.0
        weekly_spent = self._store.weekly_spent() if self._store else 0.0
        return BudgetStatus(
            daily_budget=self.daily_budget,   daily_spent=daily_spent,
            weekly_budget=self.weekly_budget, weekly_spent=weekly_spent,
            per_run_budget=self.per_run_budget, warn_at_pct=self.warn_at_pct,
        )

    def render_status(self) -> None:
        from rich.table import Table
        from rich.console import Console
        from rich import box
        s = self.status()
        t = Table(box=box.SIMPLE, show_header=False, title="[bold]Budget Status[/bold]")
        t.add_column("Key",   style="dim")
        t.add_column("Value", style="bold")

        def _row(label, spent, budget):
            if budget is None:
                t.add_row(label, "[dim]no limit[/dim]")
                return
            pct = min(100, (spent / budget) * 100)
            color = "green" if pct < 60 else "yellow" if pct < s.warn_at_pct else "red"
            t.add_row(label, f"[{color}]${spent:.4f} / ${budget:.2f} ({pct:.0f}%)[/{color}]")

        _row("Daily",    s.daily_spent,  s.daily_budget)
        _row("Weekly",   s.weekly_spent, s.weekly_budget)
        if s.per_run_budget:
            t.add_row("Per-run cap", f"${s.per_run_budget:.2f}")
        Console().print(t)

    def history(self, days: int = 7) -> list[dict]:
        return self._store.history(days) if self._store else []

    def by_model(self, days: int = 30) -> list[dict]:
        return self._store.by_model(days) if self._store else []


_guard: BudgetGuard | None = None

def get_guard() -> BudgetGuard:
    global _guard
    if _guard is None:
        _guard = BudgetGuard()
    return _guard

def reset() -> None:
    global _guard
    _guard = None