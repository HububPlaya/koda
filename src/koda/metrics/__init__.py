"""
koda.metrics
─────────────
Prometheus metrics exporter.

Two modes:

1. Push to Pushgateway after every review run (for CI/batch jobs):
       koda review ./src --metrics-push http://pushgateway:9091

2. Serve a /metrics HTTP endpoint for Prometheus to scrape (for long-running):
       koda metrics serve --port 8000

Grafana dashboard tip
─────────────────────
Import the bundled koda Grafana dashboard JSON (docs/grafana_dashboard.json)
to get pre-built panels for critical findings over time, worst files,
and per-branch trend lines out of the box.

Metrics exposed
───────────────
koda_findings_total{severity, filepath}   gauge   finding count per file/severity
koda_run_critical_total                   gauge   criticals in the last run
koda_run_warning_total                    gauge   warnings in the last run
koda_run_suggestion_total                 gauge   suggestions in the last run
koda_run_files_scanned                    gauge   files scanned in the last run
koda_run_timestamp_seconds                gauge   unix ts of the last run
koda_cache_entries                        gauge   current cache size
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any


def _get_registry():
    from prometheus_client import CollectorRegistry  # noqa: PLC0415
    return CollectorRegistry()


def push_metrics(
    results: dict[str, list[Any]],
    gateway_url: str,
    job: str = "koda",
    grouping_key: dict | None = None,
) -> None:
    """Push finding metrics to a Prometheus Pushgateway after a review run."""
    try:
        from prometheus_client import (  # noqa: PLC0415
            CollectorRegistry, Gauge, push_to_gateway,
        )
    except ImportError as exc:
        raise RuntimeError("Metrics require: pip install prometheus-client") from exc

    registry = CollectorRegistry()

    findings_gauge = Gauge(
        "koda_findings_total",
        "Number of findings per file and severity",
        ["severity", "filepath"],
        registry=registry,
    )
    run_critical   = Gauge("koda_run_critical_total",    "Criticals in last run",   registry=registry)
    run_warning    = Gauge("koda_run_warning_total",     "Warnings in last run",    registry=registry)
    run_suggestion = Gauge("koda_run_suggestion_total",  "Suggestions in last run", registry=registry)
    run_files      = Gauge("koda_run_files_scanned",     "Files scanned",           registry=registry)
    run_ts         = Gauge("koda_run_timestamp_seconds", "Unix timestamp of run",   registry=registry)

    all_findings = [f for fs in results.values() for f in fs]
    sev = lambda f: f.severity if hasattr(f, "severity") else f.get("severity", "")

    for filepath, findings in results.items():
        for s in ("critical", "warning", "suggestion"):
            findings_gauge.labels(severity=s, filepath=filepath).set(
                sum(1 for f in findings if sev(f) == s)
            )

    run_critical.set(sum(1 for f in all_findings if sev(f) == "critical"))
    run_warning.set(sum(1 for f in all_findings if sev(f) == "warning"))
    run_suggestion.set(sum(1 for f in all_findings if sev(f) == "suggestion"))
    run_files.set(len(results))
    run_ts.set(time.time())

    push_to_gateway(
        gateway_url,
        job=job,
        registry=registry,
        grouping_key=grouping_key or {
            "branch": os.environ.get("GITHUB_REF_NAME", "unknown"),
        },
    )


def write_metrics_file(results: dict[str, list[Any]], path: Path) -> None:
    """
    Write Prometheus text-format metrics to a file.
    Compatible with the node_exporter textfile collector:
        --collector.textfile.directory=/var/lib/node_exporter/textfile_collector/
    """
    try:
        from prometheus_client import (  # noqa: PLC0415
            CollectorRegistry, Gauge, write_to_textfile,
        )
    except ImportError as exc:
        raise RuntimeError("Metrics require: pip install prometheus-client") from exc

    registry = CollectorRegistry()
    sev = lambda f: f.severity if hasattr(f, "severity") else f.get("severity", "")
    all_findings = [f for fs in results.values() for f in fs]

    Gauge("koda_run_critical_total",   "Criticals",   registry=registry).set(
        sum(1 for f in all_findings if sev(f) == "critical"))
    Gauge("koda_run_warning_total",    "Warnings",    registry=registry).set(
        sum(1 for f in all_findings if sev(f) == "warning"))
    Gauge("koda_run_suggestion_total", "Suggestions", registry=registry).set(
        sum(1 for f in all_findings if sev(f) == "suggestion"))
    Gauge("koda_run_files_scanned",    "Files",       registry=registry).set(len(results))
    Gauge("koda_run_timestamp_seconds","Timestamp",   registry=registry).set(time.time())

    write_to_textfile(str(path), registry)


def serve_metrics(port: int = 8000) -> None:
    """
    Start an HTTP server on /metrics for Prometheus to scrape.
    Reads findings from the SQLite store to keep metrics current.

    Add to prometheus.yml:
        scrape_configs:
          - job_name: koda
            static_configs:
              - targets: ['localhost:8000']
    """
    try:
        from prometheus_client import start_http_server, Gauge, REGISTRY  # noqa: PLC0415
    except ImportError as exc:
        raise RuntimeError("Metrics require: pip install prometheus-client") from exc

    from koda.store import get_store  # noqa: PLC0415
    from rich.console import Console   # noqa: PLC0415

    console = Console()

    worst_files_critical = Gauge(
        "koda_worst_file_criticals",
        "Critical findings for worst files (last 30d)",
        ["filepath"],
    )
    trend_daily_criticals = Gauge(
        "koda_daily_criticals",
        "Critical findings per day (last 30d)",
        ["day"],
    )

    def _update():
        store = get_store()
        for row in store.worst_files(limit=20, days=30):
            worst_files_critical.labels(filepath=row["filepath"]).set(row["n_critical"])
        for row in store.trend(days=30):
            trend_daily_criticals.labels(day=row["day"]).set(row["critical"])

    _update()
    start_http_server(port)
    console.print(f"[green]✓[/green] Metrics server running on :{port}/metrics")
    console.print("[dim]  Prometheus scrape config:[/dim]")
    console.print(f"[dim]    - job_name: koda[/dim]")
    console.print(f"[dim]      static_configs: [{{targets: ['localhost:{port}']}}][/dim]")

    import threading  # noqa: PLC0415
    def refresh_loop():
        while True:
            time.sleep(60)
            _update()

    t = threading.Thread(target=refresh_loop, daemon=True)
    t.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        console.print("\n[dim]Metrics server stopped.[/dim]")