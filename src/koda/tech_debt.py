"""
koda.tech_debt
───────────────
Tech debt quantification: convert findings into dollar estimates.

Formula:
    cost = n_findings * avg_fix_time_hrs * severity_multiplier * hourly_rate

Usage:
    from koda.tech_debt import estimate_debt, render_debt_report
    debt = estimate_debt(results, hourly_rate=150)
    render_debt_report(debt)
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any

FIX_TIME_HOURS   = {"critical": 2.0, "warning": 0.75, "suggestion": 0.25}
SEV_MULTIPLIER   = {"critical": 4.0, "warning": 1.5,  "suggestion": 0.5}


@dataclass
class TechDebtEstimate:
    total_usd:      float
    critical_usd:   float
    warning_usd:    float
    suggestion_usd: float
    n_critical:     int
    n_warning:      int
    n_suggestion:   int
    hourly_rate:    float

    @property
    def summary(self) -> str:
        parts = [
            "Technical debt: ${:,.0f} USD".format(self.total_usd),
            "  Critical ({}):    ${:,.0f}".format(self.n_critical, self.critical_usd),
            "  Warning  ({}):    ${:,.0f}".format(self.n_warning,  self.warning_usd),
            "  Suggestion ({}): ${:,.0f}".format(self.n_suggestion, self.suggestion_usd),
            "  (at ${:.0f}/hr developer rate)".format(self.hourly_rate),
        ]
        return "\n".join(parts)


def estimate_debt(
    results: dict[str, list[Any]],
    hourly_rate: float = 150.0,
) -> TechDebtEstimate:
    """Convert review findings into a tech debt dollar estimate."""
    def _sev(f: Any) -> str:
        return f.severity if hasattr(f, "severity") else f.get("severity", "suggestion")

    all_f     = [f for fs in results.values() for f in fs]
    criticals = [f for f in all_f if _sev(f) == "critical"]
    warnings  = [f for f in all_f if _sev(f) == "warning"]
    suggests  = [f for f in all_f if _sev(f) == "suggestion"]

    def _cost(findings: list, sev: str) -> float:
        return len(findings) * FIX_TIME_HOURS[sev] * SEV_MULTIPLIER[sev] * hourly_rate

    c = _cost(criticals, "critical")
    w = _cost(warnings,  "warning")
    s = _cost(suggests,  "suggestion")

    return TechDebtEstimate(
        total_usd=c + w + s,
        critical_usd=c, warning_usd=w, suggestion_usd=s,
        n_critical=len(criticals), n_warning=len(warnings), n_suggestion=len(suggests),
        hourly_rate=hourly_rate,
    )


def render_debt_report(estimate: TechDebtEstimate) -> None:
    """Print a rich panel with the tech debt breakdown."""
    from rich.console import Console
    from rich.panel   import Panel
    console = Console()
    line1   = "[bold red]${:,.0f}[/bold red] critical  [yellow]${:,.0f}[/yellow] warnings  [cyan]${:,.0f}[/cyan] suggestions".format(
        estimate.critical_usd, estimate.warning_usd, estimate.suggestion_usd
    )
    line2   = "\n\n[bold]Total tech debt: ${:,.0f} USD[/bold]".format(estimate.total_usd)
    line3   = "\n[dim]At ${:.0f}/hr — {} findings[/dim]".format(
        estimate.hourly_rate,
        estimate.n_critical + estimate.n_warning + estimate.n_suggestion
    )
    console.print(Panel(line1 + line2 + line3, title="[bold]Tech Debt Estimate[/bold]", border_style="yellow"))