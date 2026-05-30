"""
koda.sla
─────────
SLA tracking for findings. Tracks how long findings stay open,
alerts when SLAs are breached, and supports acknowledgment.

koda.toml:
    [sla]
    critical_hours   = 24    # must be fixed within 24h
    warning_hours    = 168   # 1 week
    suggestion_days  = 30    # 30 days
    alert_on_breach  = true  # send webhook on breach
"""

from __future__ import annotations

import logging
log = logging.getLogger(__name__)
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table
from rich import box

console = Console()

DEFAULT_SLA = {
    "critical":   24,          # hours
    "warning":    168,         # hours (1 week)
    "suggestion": 720,         # hours (30 days)
}


class SLAStore:
    """Tracks finding first-seen, acknowledgment, and SLA status."""

    def __init__(self, db_path: Path | None = None) -> None:
        self._path = db_path or Path(".koda_store") / "sla.db"
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._con  = sqlite3.connect(str(self._path), check_same_thread=False)
        self._con.row_factory = sqlite3.Row
        self._migrate()

    def _migrate(self) -> None:
        self._con.executescript("""
            CREATE TABLE IF NOT EXISTS sla_findings (
                fingerprint     TEXT PRIMARY KEY,
                filepath        TEXT NOT NULL,
                severity        TEXT NOT NULL,
                title           TEXT NOT NULL,
                first_seen_ts   TEXT NOT NULL,
                last_seen_ts    TEXT NOT NULL,
                acknowledged_ts TEXT,
                acknowledged_by TEXT,
                resolved_ts     TEXT,
                sla_hours       INTEGER,
                breach_alerted  INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_sla_sev ON sla_findings(severity);
            CREATE INDEX IF NOT EXISTS idx_sla_breach ON sla_findings(breach_alerted);
        """)
        self._con.commit()

    def upsert(self, fingerprint: str, filepath: str, severity: str,
               title: str, sla_hours: int | None = None) -> None:
        now    = datetime.now(timezone.utc).isoformat()
        hours  = sla_hours or DEFAULT_SLA.get(severity, 168)
        existing = self._con.execute(
            "SELECT fingerprint FROM sla_findings WHERE fingerprint=?", (fingerprint,)
        ).fetchone()

        if existing:
            self._con.execute(
                "UPDATE sla_findings SET last_seen_ts=? WHERE fingerprint=?",
                (now, fingerprint)
            )
        else:
            self._con.execute(
                """INSERT INTO sla_findings
                   (fingerprint, filepath, severity, title, first_seen_ts, last_seen_ts, sla_hours)
                   VALUES (?,?,?,?,?,?,?)""",
                (fingerprint, filepath, severity, title, now, now, hours)
            )
        self._con.commit()

    def acknowledge(self, fingerprint: str, by: str = "user") -> bool:
        now = datetime.now(timezone.utc).isoformat()
        cur = self._con.execute(
            "UPDATE sla_findings SET acknowledged_ts=?, acknowledged_by=? WHERE fingerprint=?",
            (now, by, fingerprint)
        )
        self._con.commit()
        return cur.rowcount > 0

    def resolve(self, fingerprint: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        cur = self._con.execute(
            "UPDATE sla_findings SET resolved_ts=? WHERE fingerprint=?",
            (now, fingerprint)
        )
        self._con.commit()
        return cur.rowcount > 0

    def breached(self) -> list[dict]:
        """Return findings that have exceeded their SLA and not been acknowledged."""
        rows = self._con.execute("""
            SELECT *, (
                julianday('now') - julianday(first_seen_ts)
            ) * 24 AS age_hours
            FROM sla_findings
            WHERE resolved_ts IS NULL
              AND acknowledged_ts IS NULL
            ORDER BY severity, first_seen_ts
        """).fetchall()

        breached = []
        for r in rows:
            row = dict(r)
            if row["age_hours"] >= (row["sla_hours"] or DEFAULT_SLA.get(row["severity"], 168)):
                breached.append(row)
        return breached

    def at_risk(self, warn_pct: float = 0.8) -> list[dict]:
        """Return findings approaching SLA breach (within warn_pct of limit)."""
        rows = self._con.execute("""
            SELECT *, (julianday('now') - julianday(first_seen_ts)) * 24 AS age_hours
            FROM sla_findings
            WHERE resolved_ts IS NULL AND acknowledged_ts IS NULL
        """).fetchall()
        at_risk = []
        for r in rows:
            row = dict(r)
            limit = row["sla_hours"] or DEFAULT_SLA.get(row["severity"], 168)
            pct   = row["age_hours"] / limit
            if warn_pct <= pct < 1.0:
                row["pct_elapsed"] = round(pct * 100, 1)
                at_risk.append(row)
        return at_risk

    def record_breach_alert(self, fingerprint: str) -> None:
        self._con.execute(
            "UPDATE sla_findings SET breach_alerted=1 WHERE fingerprint=?", (fingerprint,)
        )
        self._con.commit()

    def all_open(self) -> list[dict]:
        return [dict(r) for r in self._con.execute(
            """SELECT *, (julianday('now') - julianday(first_seen_ts)) * 24 AS age_hours
               FROM sla_findings WHERE resolved_ts IS NULL
               ORDER BY severity, first_seen_ts"""
        ).fetchall()]

    def close(self) -> None:
        self._con.close()


class SLAManager:
    """High-level SLA management."""

    def __init__(self, sla_config: dict | None = None, store: SLAStore | None = None) -> None:
        from koda import config as cfg  # noqa: PLC0415
        _raw = sla_config or {}
        self._hours = {
            "critical":   int(_raw.get("critical_hours",   DEFAULT_SLA["critical"])),
            "warning":    int(_raw.get("warning_hours",    DEFAULT_SLA["warning"])),
            "suggestion": int(_raw.get("suggestion_days", DEFAULT_SLA["suggestion"] // 24)) * 24,
        }
        self._alert_on_breach = _raw.get("alert_on_breach", True)
        self._store = store or SLAStore()

    def record_findings(self, results: dict[str, list]) -> None:
        """Record all findings from a review run into the SLA store."""
        from koda.store import _fingerprint  # noqa: PLC0415
        sev  = lambda f: f.severity if hasattr(f,"severity") else f.get("severity","")
        titl = lambda f: f.title    if hasattr(f,"title")    else f.get("title","")

        for filepath, findings in results.items():
            for f in findings:
                fp    = _fingerprint(filepath, titl(f))
                hours = self._hours.get(sev(f), 168)
                self._store.upsert(fp, filepath, sev(f), titl(f), sla_hours=hours)

    def check_breaches(self, notify: bool = True) -> list[dict]:
        """Check for SLA breaches and optionally send alerts."""
        breached = self._store.breached()
        if not breached:
            return []

        if notify and self._alert_on_breach:
            webhook = os.environ.get("KODA_WEBHOOK_URL") or os.environ.get("DEVAI_WEBHOOK_URL")
            if webhook:
                self._alert_breach(breached, webhook)

        # Mark as alerted
        for b in breached:
            if not b.get("breach_alerted"):
                self._store.record_breach_alert(b["fingerprint"])

        return breached

    def _alert_breach(self, breached: list[dict], webhook_url: str) -> None:
        from koda.sinks.webhook import _build_generic_payload  # noqa: PLC0415
        payload = {
            "source": "koda-sla",
            "type":   "sla_breach",
            "count":  len(breached),
            "items":  [
                {"filepath": b["filepath"], "severity": b["severity"],
                 "title": b["title"], "age_hours": round(b["age_hours"], 1),
                 "sla_hours": b["sla_hours"]}
                for b in breached[:10]
            ]
        }
        import urllib.request
        body = json.dumps(payload).encode()
        req  = urllib.request.Request(
            webhook_url, data=body,
            headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            urllib.request.urlopen(req, timeout=10)
        except Exception as exc:
            log.debug("Suppressed at __init__.py:226: %s", exc)

    def render_status(self) -> None:
        """Render SLA status table."""
        open_findings = self._store.all_open()
        breached      = self._store.breached()
        at_risk       = self._store.at_risk()

        if not open_findings:
            console.print("[green]✓ No open SLA findings.[/green]")
            return

        t = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold",
                  title=f"SLA Status — {len(open_findings)} open findings")
        t.add_column("Severity", width=10)
        t.add_column("File")
        t.add_column("Finding")
        t.add_column("Age", justify="right", width=10)
        t.add_column("SLA", justify="right", width=10)
        t.add_column("Status", width=12)

        breach_fps = {b["fingerprint"] for b in breached}
        risk_fps   = {r["fingerprint"] for r in at_risk}

        for f in open_findings[:20]:
            age   = round(f.get("age_hours", 0), 1)
            limit = f.get("sla_hours", 168)
            fp    = f.get("fingerprint", "")

            if fp in breach_fps:
                status = "[bold red]BREACHED[/bold red]"
            elif fp in risk_fps:
                status = "[yellow]AT RISK[/yellow]"
            else:
                status = "[green]OK[/green]"

            sev   = f.get("severity","")
            color = {"critical":"bold red","warning":"yellow","suggestion":"cyan"}.get(sev,"white")
            t.add_row(
                f"[{color}]{sev}[/{color}]",
                f.get("filepath","")[-40:],
                f.get("title","")[:40],
                f"{age:.0f}h",
                f"{limit}h",
                status,
            )

        console.print(t)
        if breached:
            console.print(f"\n[bold red]⚠ {len(breached)} SLA breach(es)![/bold red]")


_sla_manager: SLAManager | None = None

def get_sla_manager() -> SLAManager:
    global _sla_manager
    if _sla_manager is None:
        _sla_manager = SLAManager()
    return _sla_manager

def reset() -> None:
    global _sla_manager
    _sla_manager = None