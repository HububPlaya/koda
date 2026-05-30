"""
koda.cost
──────────
Estimates token usage and cost before making any API calls.

    koda review ./src --estimate
    koda review ./src --estimate --model claude-opus-4-6

Outputs a cost estimate table so teams can budget before running.
Also used internally to warn when a run will be expensive.

Pricing (as of 2026 — update as needed, or pull from API)
----------------------------------------------------------
Prices are per million tokens (input / output).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# $/million tokens — (input, output)
PRICING: dict[str, tuple[float, float]] = {
    # Anthropic
    "claude-opus-4-6":               (15.00, 75.00),
    "claude-sonnet-4-20250514":       ( 3.00, 15.00),
    "claude-sonnet-4-6":              ( 3.00, 15.00),
    "claude-haiku-4-5-20251001":      ( 0.25,  1.25),
    # OpenAI
    "gpt-4o":                         ( 5.00, 15.00),
    "gpt-4o-mini":                    ( 0.15,  0.60),
    "gpt-4-turbo":                    (10.00, 30.00),
    "o1":                             (15.00, 60.00),
    # Ollama (local) — free
    "llama3":                         ( 0.00,  0.00),
    "mistral":                        ( 0.00,  0.00),
    "codellama":                      ( 0.00,  0.00),
}

# Rough tokens-per-char ratios
CHARS_PER_TOKEN = 4
# Average output tokens per file review
AVG_OUTPUT_TOKENS = 400


@dataclass
class CostEstimate:
    model: str
    files: int
    input_tokens: int
    output_tokens: int
    input_cost_usd: float
    output_cost_usd: float
    total_cost_usd: float
    cached_files: int = 0

    @property
    def effective_cost_usd(self) -> float:
        """Cost after subtracting cached files (cache hits are free)."""
        if self.files == 0:
            return self.total_cost_usd
        uncached  = max(0, self.files - self.cached_files)
        fraction  = uncached / self.files
        return round(self.total_cost_usd * fraction, 6)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    def __str__(self) -> str:
        cached_note = f" ({self.cached_files} cached)" if self.cached_files else ""
        return (
            f"Model: {self.model}\n"
            f"Files: {self.files}{cached_note}\n"
            f"Est. input tokens:  {self.input_tokens:,}\n"
            f"Est. output tokens: {self.output_tokens:,}\n"
            f"Est. total cost:    ${self.total_cost_usd:.4f} USD"
        )


def _count_tokens(text: str) -> int:
    """Rough token count — accurate enough for estimation."""
    return max(1, len(text) // CHARS_PER_TOKEN)


def estimate(
    files: list[Path],
    model: str | None = None,
    cached_files: int = 0,
) -> CostEstimate:
    """
    Estimate cost for reviewing the given files with the given model.

    Parameters
    ----------
    files:          Files to be reviewed.
    model:          Model name. Falls back to KODA_MODEL or default.
    cached_files:   How many files will be served from cache (no cost).
    """
    active_model = model or os.environ.get("KODA_MODEL") or os.environ.get("DEVAI_MODEL", "claude-sonnet-4-20250514")

    # System prompt tokens (approximate)
    system_tokens = 200

    total_input  = 0
    total_output = 0
    billable_files = [f for i, f in enumerate(files) if i >= cached_files]

    for filepath in billable_files:
        try:
            source = filepath.read_text(errors="replace")
        except OSError:
            source = ""
        file_tokens   = _count_tokens(source[:6000])  # we cap at 6000 chars
        total_input  += system_tokens + file_tokens
        total_output += AVG_OUTPUT_TOKENS

    in_price, out_price = PRICING.get(active_model, (5.00, 15.00))
    input_cost  = (total_input  / 1_000_000) * in_price
    output_cost = (total_output / 1_000_000) * out_price

    return CostEstimate(
        model=active_model,
        files=len(files),
        input_tokens=total_input,
        output_tokens=total_output,
        input_cost_usd=input_cost,
        output_cost_usd=output_cost,
        total_cost_usd=input_cost + output_cost,
        cached_files=cached_files,
    )


def render_estimate(est: CostEstimate) -> None:
    from rich.console import Console
    from rich.table import Table
    from rich import box

    console = Console()
    t = Table(box=box.SIMPLE, show_header=False, title="[bold]Cost Estimate[/bold]")
    t.add_column("Key",   style="dim")
    t.add_column("Value", style="bold")

    color = "green" if est.total_cost_usd < 0.10 else "yellow" if est.total_cost_usd < 1.00 else "red"
    t.add_row("Model",          est.model)
    t.add_row("Files",          f"{est.files} ({est.cached_files} cached → $0)")
    t.add_row("Input tokens",   f"{est.input_tokens:,}")
    t.add_row("Output tokens",  f"{est.output_tokens:,}")
    t.add_row("Input cost",     f"${est.input_cost_usd:.4f}")
    t.add_row("Output cost",    f"${est.output_cost_usd:.4f}")
    t.add_row("Total",          f"[{color}]${est.total_cost_usd:.4f} USD[/{color}]")

    if est.total_cost_usd == 0:
        t.add_row("", "[green]Local model — no cost[/green]")

    console.print(t)