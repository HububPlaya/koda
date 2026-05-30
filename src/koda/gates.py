"""
koda.gates
───────────
Review gates: block merges when critical findings appear in protected paths.

Configure in koda.toml:
    [[gates]]
    name    = "payments security"
    paths   = ["src/payments/", "src/billing/"]
    severity = "critical"
    action   = "block"     # "block" | "warn"

    [[gates]]
    name    = "auth hardening"
    paths   = ["src/auth/", "src/oauth/"]
    severity = "warning"
    action   = "block"

Usage in CI:
    koda review --gates   # exits 1 if any gate is breached

Programmatic:
    from koda.gates import evaluate_gates, GateBreach
    breaches = evaluate_gates(results, gates_config)
    if breaches:
        sys.exit(1)
"""

from __future__ import annotations

import fnmatch
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

SEVERITY_RANK = {"critical": 0, "warning": 1, "suggestion": 2}


@dataclass
class Gate:
    name:     str
    paths:    list[str]
    severity: str   = "critical"
    action:   str   = "block"    # "block" | "warn"


@dataclass
class GateBreach:
    gate:     Gate
    filepath: str
    findings: list[Any]   # list of Finding that triggered the breach


@dataclass
class GateResult:
    breaches:  list[GateBreach]       = field(default_factory=list)
    warnings:  list[GateBreach]       = field(default_factory=list)
    evaluated: int                    = 0

    @property
    def blocked(self) -> bool:
        return bool(self.breaches)

    @property
    def summary(self) -> str:
        if not self.breaches and not self.warnings:
            return f"✓ All {self.evaluated} gates passed"
        parts = []
        if self.breaches:
            parts.append(f"✗ {len(self.breaches)} gate(s) breached (blocking)")
        if self.warnings:
            parts.append(f"⚠ {len(self.warnings)} gate(s) warned")
        return " | ".join(parts)


def _file_matches_gate(filepath: str, gate: Gate) -> bool:
    """Return True if filepath matches any of the gate's path patterns."""
    fp = filepath.replace("\\", "/")
    for pattern in gate.paths:
        pattern = pattern.rstrip("/")
        # Exact prefix match
        if fp.startswith(pattern) or fp.startswith(pattern + "/"):
            return True
        # Glob pattern match
        if fnmatch.fnmatch(fp, pattern) or fnmatch.fnmatch(fp, f"{pattern}/*"):
            return True
    return False


def _sev(f: Any) -> str:
    return f.severity if hasattr(f, "severity") else f.get("severity", "suggestion")


def evaluate_gates(
    results: dict[str, list[Any]],
    gates: list[Gate] | None = None,
) -> GateResult:
    """
    Evaluate all configured gates against review results.

    Gates are loaded from koda.toml [gates] sections if not provided.
    Returns GateResult with breaches (blocking) and warnings (non-blocking).
    """
    if gates is None:
        gates = _load_gates_from_config()

    gate_result = GateResult(evaluated=len(gates))

    for gate in gates:
        gate_rank = SEVERITY_RANK.get(gate.severity, 2)

        for filepath, findings in results.items():
            if not _file_matches_gate(filepath, gate):
                continue

            # Find findings that meet or exceed the gate's severity
            triggering = [
                f for f in findings
                if SEVERITY_RANK.get(_sev(f), 2) <= gate_rank
            ]
            if not triggering:
                continue

            breach = GateBreach(gate=gate, filepath=filepath, findings=triggering)
            if gate.action == "block":
                gate_result.breaches.append(breach)
            else:
                gate_result.warnings.append(breach)

    return gate_result


def _load_gates_from_config() -> list[Gate]:
    """Load gate definitions from koda.toml [[gates]] sections."""
    try:
        from koda import config as cfg  # noqa: PLC0415
        c    = cfg.get()
        raw  = c.get("gates", default=[]) if callable(getattr(c, "get", None)) else []
        raw  = getattr(c, "gates", raw)
        if not raw:
            return []
        return [
            Gate(
                name=g.get("name", f"gate_{i}"),
                paths=g.get("paths", []),
                severity=g.get("severity", "critical"),
                action=g.get("action", "block"),
            )
            for i, g in enumerate(raw)
        ]
    except Exception as exc:
        log.debug("Could not load gates from config: %s", exc)
        return []


def render_gate_result(result: GateResult) -> None:
    """Print gate evaluation results to console."""
    from rich.console import Console  # noqa: PLC0415
    console = Console()

    if not result.breaches and not result.warnings:
        console.print(f"[green]✓[/green] All {result.evaluated} gate(s) passed")
        return

    for breach in result.breaches:
        console.print(
            f"[bold red]✗ Gate breached:[/bold red] {breach.gate.name}\n"
            f"  File: {breach.filepath}\n"
            f"  {len(breach.findings)} finding(s) at or above "
            f"[bold]{breach.gate.severity}[/bold] severity"
        )

    for warn in result.warnings:
        console.print(
            f"[yellow]⚠ Gate warning:[/yellow] {warn.gate.name}\n"
            f"  File: {warn.filepath}\n"
            f"  {len(warn.findings)} finding(s) at or above "
            f"[bold]{warn.gate.severity}[/bold] severity"
        )

    if result.blocked:
        console.print(
            f"\n[bold red]Merge blocked[/bold red] — "
            f"{len(result.breaches)} gate(s) failed.\n"
            "Fix the findings or update gate configuration in koda.toml."
        )